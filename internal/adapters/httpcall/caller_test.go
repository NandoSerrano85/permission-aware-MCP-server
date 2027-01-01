package httpcall_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/standin"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

const site = "https://site.example.test"

func caller(system *standin.System, sign httpcall.Sign) *httpcall.Caller {
	return &httpcall.Caller{
		Base: site, Client: httpcall.NewClient(system), Sign: sign, Clock: func() float64 { return 1_800_000_000 },
	}
}

func decoded(t *testing.T, text string) any {
	t.Helper()
	value, err := domain.Decode([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestACallSaysWhatItSendsAndWhatItTakes(t *testing.T) {
	system := &standin.System{Answers: []standin.Answer{{Status: 200, Body: `{"a":1}`}}}
	calls := caller(system, httpcall.Basic("someone", "word"))
	answer, err := calls.JSON(context.Background(), "things", http.MethodGet, "/things", url.Values{"q": {"a b&c"}, "n": {"2"}}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if text, _ := httpcall.StrOf(answer, "a"); text != "1" {
		t.Fatalf("%#v", answer)
	}
	read := system.Sent()[0]
	if read.Method != "GET" || read.To != site || read.Path != "/things" || read.Query["q"] != "a b&c" || read.Query["n"] != "2" ||
		*read.Accept != "application/json" || read.ContentType != nil || read.Body != "" || *read.Authorization != "Basic someone:word" {
		t.Fatalf("%+v", read)
	}

	// A body is sent as JSON, as Python writes it: in the order given, nothing escaped.
	body := domain.Object{{Key: "note", Value: "é <b>"}, {Key: "a", Value: true}}
	if _, err := calls.JSON(context.Background(), "things", http.MethodPost, "/things", nil, body, false); err != nil {
		t.Fatal(err)
	}
	written := system.Sent()[1]
	if written.Body != `{"note":"é <b>","a":true}` || *written.ContentType != "application/json" || len(written.Query) != 0 {
		t.Fatalf("%+v", written)
	}
}

func TestEachStatusIsItsOwnErrorAndNoneCarriesTheAnswer(t *testing.T) {
	for _, c := range []struct {
		status       int
		missingIsNil bool
		want         string // "" for no error
	}{
		{200, false, ""}, {201, false, ""}, {204, false, ""}, {299, false, ""},
		{300, false, "ticketing system returned HTTP 300"},
		{302, false, "ticketing system returned HTTP 302"},
		{400, false, "ticketing system returned HTTP 400"},
		{401, false, "ticketing system refused the account's credentials or role"},
		{403, false, "ticketing system refused the account's credentials or role"},
		{404, false, "ticketing system returned HTTP 404"},
		{404, true, ""},
		{409, false, "the ticket changed while it was being written"},
		{429, false, "ticketing system is rate limiting requests (asked to wait 7 s)"},
		{500, false, "ticketing system returned HTTP 500"},
		{503, true, "ticketing system returned HTTP 503"},
	} {
		system := &standin.System{Answers: []standin.Answer{{
			Status: c.status, Body: `{"hidden":"echoed"}`,
			Headers: map[string]string{"Retry-After": "7", "Location": "https://elsewhere.example.test/"},
		}}}
		answer, err := caller(system, httpcall.Bearer("word")).JSON(context.Background(), "things", http.MethodGet, "/x", nil, nil, c.missingIsNil)
		if len(system.Sent()) != 1 {
			t.Fatalf("%d: %d requests", c.status, len(system.Sent()))
		}
		if c.want == "" {
			if err != nil || (c.status == 404) != (answer == nil) {
				t.Errorf("%d: %#v, %v", c.status, answer, err)
			}
			continue
		}
		if err == nil || err.Error() != c.want || answer != nil {
			t.Errorf("%d: %#v, %v", c.status, answer, err)
			continue
		}
		var limited *ports.RateLimitedError
		if isLimit := errors.As(err, &limited); isLimit != (c.status == 429) || (isLimit && limited.RetryAfter != 7) {
			t.Errorf("%d: %#v", c.status, err)
		}
		if (c.status == 409) != errors.Is(err, httpcall.Changed) {
			t.Errorf("%d: %#v", c.status, err)
		}
	}
}

func TestAnAnswerWithNoBodyIsNothingAndOneThatIsNotJSONIsUnexpected(t *testing.T) {
	for body, want := range map[string]error{
		``: nil, `null`: nil, `{}`: nil, `[]`: nil, `<html>Sign in</html>`: httpcall.Unexpected, `{"a":`: httpcall.Unexpected,
		`{"a":1} x`: httpcall.Unexpected, "\xff": httpcall.Unexpected,
	} {
		system := &standin.System{Answers: []standin.Answer{{Status: 200, Body: body}}}
		answer, err := caller(system, httpcall.Bearer("word")).JSON(context.Background(), "things", http.MethodGet, "/x", nil, nil, false)
		if !errors.Is(err, want) || (want != nil && answer != nil) || (body == "" && answer != nil) {
			t.Errorf("%q: %#v, %v", body, answer, err)
		}
	}
}

func TestARefusedCallIsSentOnceMoreOnlyWhenTheSignerHasSomethingNew(t *testing.T) {
	for _, c := range []struct {
		name     string
		again    bool
		answers  []int
		requests []string // what each was signed with
		wantErr  string
	}{
		{"nothing new", false, []int{401, 200}, []string{"Bearer first"}, "ticketing system refused the account's credentials or role"},
		{"something new", true, []int{401, 200}, []string{"Bearer first", "Bearer after first"}, ""},
		{"refused twice", true, []int{401, 401, 200}, []string{"Bearer first", "Bearer after first"},
			"ticketing system refused the account's credentials or role"},
		{"a 403 is not tried again", true, []int{403, 200}, []string{"Bearer first"},
			"ticketing system refused the account's credentials or role"},
		{"not refused", true, []int{200}, []string{"Bearer first"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			system := &standin.System{}
			for _, status := range c.answers {
				system.Answers = append(system.Answers, standin.Answer{Status: status, Body: `{}`})
			}
			sign := func(request *http.Request, refused string) (string, bool, error) {
				token := "first"
				if refused != "" {
					token = "after " + refused
				}
				request.Header.Set("Authorization", "Bearer "+token)
				return token, c.again, nil
			}
			_, err := caller(system, sign).JSON(context.Background(), "things", http.MethodPut, "/x", nil, domain.Object{{Key: "a", Value: "b"}}, false)
			if (err == nil) != (c.wantErr == "") || (err != nil && err.Error() != c.wantErr) {
				t.Fatal(err)
			}
			var signed []string
			for _, request := range system.Sent() {
				if request.Body != `{"a":"b"}` {
					t.Fatalf("%+v", request)
				}
				signed = append(signed, *request.Authorization)
			}
			standin.Same(t, signed, c.requests)
		})
	}
}

func TestACallThatCannotBeSignedIsNotSent(t *testing.T) {
	system := &standin.System{}
	none := ports.BackendError("no token")
	_, err := caller(system, func(*http.Request, string) (string, bool, error) { return "", true, none }).
		JSON(context.Background(), "things", http.MethodGet, "/x", nil, nil, false)
	if !errors.Is(err, none) || len(system.Sent()) != 0 {
		t.Fatal(err, len(system.Sent()))
	}
}

func TestAnAddressThatIsNotOneIsNotShown(t *testing.T) {
	calls := caller(&standin.System{}, httpcall.Bearer("word"))
	calls.Base = "https://site.example.test\x7f"
	_, err := calls.JSON(context.Background(), "things", http.MethodGet, "/x", nil, nil, false)
	if err == nil || err.Error() != "ticketing system unreachable (InvalidURL)" {
		t.Fatal(err)
	}
}

// What Python's `value or ""`, `str(value)`, `value[name]` and `value.get(name)` do.
func TestValuesAreReadAsThePythonAdaptersReadThem(t *testing.T) {
	for text, want := range map[string]struct {
		truthy bool
		str    string // "!" when it cannot be written as text
	}{
		`null`: {false, "None"}, `""`: {false, ""}, `"0"`: {true, "0"}, `" "`: {true, " "}, `false`: {false, "False"},
		`true`: {true, "True"}, `0`: {false, "0"}, `0.0`: {false, "0.0"}, `-0`: {false, "0"}, `0e5`: {false, "0.0"},
		`7`: {true, "7"}, `1.50`: {true, "1.5"}, `1e3`: {true, "1000.0"}, `NaN`: {true, "nan"},
		`Infinity`: {true, "inf"}, `-Infinity`: {true, "-inf"}, `12345678901234567890123`: {true, "12345678901234567890123"},
		`[]`: {false, "!"}, `{}`: {false, "!"}, `[0]`: {true, "!"}, `{"a":null}`: {true, "!"},
	} {
		value := decoded(t, text)
		if got := httpcall.Truthy(value); got != want.truthy {
			t.Errorf("%s: truthy %v", text, got)
		}
		got, err := httpcall.Str(value)
		if want.str == "!" {
			if !errors.Is(err, httpcall.Unexpected) {
				t.Errorf("%s: str %q, %v", text, got, err)
			}
		} else if err != nil || got != want.str {
			t.Errorf("%s: str %q, %v", text, got, err)
		}
		// str(value or ""): nothing for what is not truthy, a list or an object included.
		got, err = httpcall.Text(value)
		switch {
		case !want.truthy && (err != nil || got != ""):
			t.Errorf("%s: text %q, %v", text, got, err)
		case want.truthy && want.str == "!" && !errors.Is(err, httpcall.Unexpected):
			t.Errorf("%s: text %q, %v", text, got, err)
		case want.truthy && want.str != "!" && (err != nil || got != want.str):
			t.Errorf("%s: text %q, %v", text, got, err)
		}
	}

	record := decoded(t, `{"a":"x","none":null,"n":5,"list":[1],"a":"last"}`)
	if got, err := httpcall.StrOf(record, "a"); err != nil || got != "last" { // as Python keeps the last of two
		t.Errorf("%q, %v", got, err)
	}
	if got, err := httpcall.StrOf(record, "none"); err != nil || got != "None" {
		t.Errorf("%q, %v", got, err)
	}
	if got, err := httpcall.TextOf(record, "none"); err != nil || got != "" {
		t.Errorf("%q, %v", got, err)
	}
	if got, err := httpcall.TextOf(record, "missing"); err != nil || got != "" {
		t.Errorf("%q, %v", got, err)
	}
	if _, err := httpcall.StrOf(record, "missing"); !errors.Is(err, httpcall.Unexpected) {
		t.Error(err)
	}
	if _, err := httpcall.TextOf(record, "list"); !errors.Is(err, httpcall.Unexpected) {
		t.Error(err)
	}
	if list, err := httpcall.List(decoded(t, `[1,2]`)); err != nil || len(list) != 2 {
		t.Error(list, err)
	}
	for _, notOne := range []string{`null`, `"ab"`, `{}`, `{"0":1}`, `3`} {
		if _, err := httpcall.List(decoded(t, notOne)); !errors.Is(err, httpcall.Unexpected) {
			t.Errorf("%s is a list", notOne)
		}
	}
	for _, notOne := range []string{`null`, `"a"`, `["a"]`, `3`} {
		if _, err := httpcall.Get(decoded(t, notOne), "a"); !errors.Is(err, httpcall.Unexpected) {
			t.Errorf("%s has fields", notOne)
		}
		if _, err := httpcall.Item(decoded(t, notOne), "a"); !errors.Is(err, httpcall.Unexpected) {
			t.Errorf("%s has fields", notOne)
		}
	}
}

func TestAReaderGivesNothingAfterTheFirstThingOutOfShape(t *testing.T) {
	record := decoded(t, `{"a":"x","b":{"c":"y"},"list":[1]}`)
	var read httpcall.Reader
	if got := read.StrOf(record, "a") + read.TextOf(read.Get(record, "b"), "c") + read.TextOf(record, "missing"); got != "xy" || read.Err() != nil {
		t.Fatal(got, read.Err())
	}
	if len(read.List(read.Item(record, "list"))) != 1 || read.Str(nil) != "None" || read.Text(nil) != "" || read.Err() != nil {
		t.Fatal(read.Err())
	}
	if got := read.StrOf(record, "missing"); got != "" || !errors.Is(read.Err(), httpcall.Unexpected) {
		t.Fatal(got, read.Err())
	}
	// What could be read is not, once something could not.
	if read.StrOf(record, "a") != "" || read.Item(record, "a") != nil || read.Get(record, "b") != nil ||
		read.List(decoded(t, `[1]`)) != nil || read.Str("x") != "" || read.Text("x") != "" || read.TextOf(record, "a") != "" {
		t.Fatal("it went on reading")
	}

	var other httpcall.Reader
	other.Fail()
	other.Fail()
	if !errors.Is(other.Err(), httpcall.Unexpected) || other.StrOf(record, "a") != "" {
		t.Fatal(other.Err())
	}
}

func TestTextIsANumberWhenPythonsFloatSaysSo(t *testing.T) {
	for text, want := range map[string]float64{
		"3600": 3600, " 12.5\n": 12.5, "+7": 7, "-0.5": -0.5, "1_000": 1000, "1e3": 1000, ".5": 0.5, "5.": 5,
		"٣٦٠٠": 3600, "inf": math.Inf(1), "-Infinity": math.Inf(-1), "1e999": math.Inf(1), "\u00a012\u2003": 12,
	} {
		if got, is := httpcall.Float(text); !is || got != want {
			t.Errorf("%q: %v, %v", text, got, is)
		}
	}
	if got, is := httpcall.Float("NaN"); !is || !math.IsNaN(got) {
		t.Error(got, is)
	}
	for _, text := range []string{"", " ", "abc", "1__0", "_1", "1_", "0x10", "1e", "1,5", "12 3", "--1", "1.2.3", "in", "١_"} {
		if got, is := httpcall.Float(text); is {
			t.Errorf("%q is %v", text, got)
		}
	}
}

// Which failures may pass if the call is made again later, and which will not.
func TestWhichFailuresMayPass(t *testing.T) {
	for _, c := range []struct {
		failure error
		wait    float64
		may     bool
	}{
		{ports.BackendError("ticketing system unreachable (ConnectError)"), 0, true},
		{ports.BackendError("ticketing system unreachable (RemoteProtocolError)"), 0, true},
		{ports.BackendError("ticketing system unreachable (ReadTimeout)"), 0, true},
		{ports.BackendError("ticketing system returned HTTP 500"), 0, true},
		{ports.BackendError("ticketing system returned HTTP 503"), 0, true},
		{ports.BackendError("ticketing system returned HTTP 599"), 0, true},
		{ports.BackendError("ticketing system gave no token for the OAuth client (HTTP 502)"), 0, true},
		{&ports.RateLimitedError{RetryAfter: 7}, 7, true},
		{fmt.Errorf("wrapped: %w", &ports.RateLimitedError{RetryAfter: 2.5}), 2.5, true},
		// An address that is not one stays wrong, and so does everything the system decided.
		{ports.BackendError("ticketing system unreachable (InvalidURL)"), 0, false},
		{ports.BackendError("ticketing system returned HTTP 400"), 0, false},
		{ports.BackendError("ticketing system returned HTTP 404"), 0, false},
		{ports.BackendError("ticketing system returned HTTP 302"), 0, false},
		{ports.BackendError("ticketing system returned HTTP 409"), 0, false},
		{ports.BackendError("ticketing system returned HTTP 5000"), 0, false},
		{ports.BackendError("ticketing system returned HTTP 50"), 0, false},
		{ports.BackendError("ticketing system gave no token for the OAuth client (HTTP 401)"), 0, false},
		{ports.BackendError("ticketing system refused the account's credentials or role"), 0, false},
		{httpcall.Unexpected, 0, false},
		{ports.BackendError("JIRA_SITE_URL must be an https atlassian.net address"), 0, false},
		{errors.New("ticketing system returned HTTP 503"), 0, false}, // not this package's to judge
		{domain.InvalidInput("ticketing system unreachable (ConnectError)"), 0, false},
	} {
		if wait, may := httpcall.MayPass(c.failure); wait != c.wait || may != c.may {
			t.Errorf("%v: %v, %v", c.failure, wait, may)
		}
	}
	// Every failure of a call that this package words as unreachable is one of these.
	for _, kind := range []string{"ConnectError", "ConnectTimeout", "ReadTimeout", "ReadError", "WriteError", "RemoteProtocolError", "NetworkError"} {
		if _, may := httpcall.MayPass(ports.BackendError("ticketing system unreachable (" + kind + ")")); !may {
			t.Errorf("%s does not pass", kind)
		}
	}
}

// Asked again only when someone is there to ask, and for as long as they say.
func TestACallIsMadeAgainOnlyWhenAsked(t *testing.T) {
	system := &standin.System{Answers: []standin.Answer{{Status: 503}, {Status: 503}, standin.OK(`{"a":1}`), {Status: 503}}}
	caller := &httpcall.Caller{Base: "https://example.atlassian.net", Client: httpcall.NewClient(system), Sign: httpcall.Bearer("t"),
		Clock: func() float64 { return 0 }}
	var tries []int
	caller.Again = func(err error, try int) bool {
		if err == nil || err.Error() != "ticketing system returned HTTP 503" {
			t.Errorf("asked about %v", err)
		}
		tries = append(tries, try)
		return true
	}
	if _, err := caller.JSON(context.Background(), "things", http.MethodGet, "/x", nil, nil, false); err != nil || len(system.Sent()) != 3 || fmt.Sprint(tries) != "[1 2]" {
		t.Fatalf("%v after %d requests, asked %v", err, len(system.Sent()), tries)
	}
	// With no one to ask, once.
	caller.Again = nil
	if _, err := caller.JSON(context.Background(), "things", http.MethodPost, "/x", nil, domain.Object{}, false); err == nil || len(system.Sent()) != 4 {
		t.Fatalf("%v after %d requests", err, len(system.Sent()))
	}
	// And when the answer is no, once.
	system = &standin.System{Answers: []standin.Answer{{Status: 503}, standin.OK(`{}`)}}
	caller.Client, caller.Again = httpcall.NewClient(system), func(error, int) bool { return false }
	if _, err := caller.JSON(context.Background(), "things", http.MethodGet, "/x", nil, nil, false); err == nil || len(system.Sent()) != 1 {
		t.Fatalf("%v after %d requests", err, len(system.Sent()))
	}
}
