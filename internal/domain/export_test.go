package domain

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

type exported struct {
	Export struct {
		Log     string
		Entries []struct{ Line, Event string }
	} `json:"audit_export"`
}

func recordedExport(t *testing.T) exported {
	t.Helper()
	data, err := os.ReadFile("../recorded/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v exported
	if err := json.Unmarshal(data, &v); err != nil || len(v.Export.Entries) < 15 {
		t.Fatal(err, "or too few entries are recorded")
	}
	return v
}

func TestExportsAreThePythonServers(t *testing.T) {
	v := recordedExport(t).Export
	var lines []string
	for _, e := range v.Entries {
		lines = append(lines, e.Line)
	}
	entries, err := ReadExport(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil || len(entries) != len(lines) {
		t.Fatal(len(entries), err)
	}
	if seq, broken := FirstBrokenLink(entries); broken {
		t.Errorf("the chain is broken at %d", seq)
	}
	for i, e := range entries {
		if got := ExportLine(e); got != lines[i] {
			t.Errorf("%s\nPython:\n%s", got, lines[i])
		}
		// Recorded with the version the Python server had then.
		var event struct {
			Metadata struct{ Product struct{ Version string } }
		}
		if err := json.Unmarshal([]byte(v.Entries[i].Event), &event); err != nil || event.Metadata.Product.Version == "" {
			t.Fatal(err, "or the event has no version")
		}
		if got := (Format{SortKeys: true, Spaced: true}).Encode(OCSF(e, v.Log, event.Metadata.Product.Version)); got != v.Entries[i].Event {
			t.Errorf("%s\nPython:\n%s", got, v.Entries[i].Event)
		}
	}
}

func TestAnExportIsReadAsItIsWrittenOrNotAtAll(t *testing.T) {
	line := recordedExport(t).Export.Entries[0].Line
	with := func(old, now string) string {
		if !strings.Contains(line, old) {
			t.Fatalf("%q is not in the line", old)
		}
		return strings.Replace(line, old, now, 1)
	}
	for name, c := range map[string]struct{ text, says string }{
		"blank lines":        {"\n \u2003\r\n" + line + "\r\r\n", ""},
		"not JSON":           {line + "\n{", "line 2 is not JSON"},
		"not JSON, later":    {"\n" + line + "\n\n{", "line 4 is not JSON"},
		"a byte order mark":  {"\ufeff" + line, "line 1 is not JSON"},
		"half a character":   {with("said", `\ud800`), "line 1 is not JSON"},
		"not UTF-8":          {with("said", "\xff"), "line 1 is not JSON"},
		"a list":             {"[1]", "line 1 is not an audit entry"},
		"one field":          {`{"seq":1}`, "line 1 is not an audit entry"},
		"one more":           {with("{", `{"more":1,`), "line 1 is not an audit entry"},
		"a name twice":       {with("{", `{"user":"x",`), "line 1 names a field twice"},
		"a name twice, same": {with("{", `{"user":"alice",`), "line 1 names a field twice"},
		"another name":       {with(`"tool"`, `"tule"`), "line 1 is not an audit entry"},
		"a number as text":   {with(`"seq":1,`, `"seq":"1",`), "wrong type"},
		"a number, true":     {with(`"seq":1,`, `"seq":true,`), "wrong type"},
		"a number too long":  {with(`"seq":1,`, `"seq":99999999999999999999,`), "wrong type"},
		"a time as text":     {with(`"at":1797379200.0005`, `"at":"1797379200.0005"`), "seq or time of the wrong type"},
		"a time, whole":      {with(`"at":1797379200.0005`, `"at":1797379200`), "seq or time of the wrong type"},
		"a time, not one":    {with(`"at":1797379200.0005`, `"at":NaN`), "seq or time of the wrong type"},
		"a time without end": {with(`"at":1797379200.0005`, `"at":Infinity`), "seq or time of the wrong type"},
		"no user":            {with(`"user":"alice"`, `"user":null`), "a field of the wrong type"},
	} {
		entries, err := ReadExport(strings.NewReader(c.text))
		if c.says == "" && (err != nil || len(entries) != 1) || c.says != "" && (err == nil || !strings.Contains(err.Error(), c.says)) {
			t.Errorf("%s: %d entries, %v", name, len(entries), err)
		}
	}
}

func TestEveryLineEndEndsALine(t *testing.T) {
	recorded := recordedExport(t).Export.Entries
	one, two := recorded[0].Line, recorded[1].Line
	for _, end := range []string{"\n", "\r\n", "\r"} {
		text := one + end + two + end
		// However the file comes: whole, or a byte at a time.
		for name, file := range map[string]io.Reader{"whole": strings.NewReader(text), "in bytes": iotest.OneByteReader(strings.NewReader(text))} {
			if entries, err := ReadExport(file); err != nil || len(entries) != 2 {
				t.Errorf("%q, %s: %d entries, %v", end, name, len(entries), err)
			}
		}
		wrong := one + end + end + "{"
		for name, file := range map[string]io.Reader{"whole": strings.NewReader(wrong), "in bytes": iotest.OneByteReader(strings.NewReader(wrong))} {
			if _, err := ReadExport(file); err == nil || err.Error() != "line 3 is not JSON" {
				t.Errorf("%q, %s: %v", end, name, err)
			}
		}
	}
}

func TestAFileThatFailsHalfWayIsNoExport(t *testing.T) {
	line := recordedExport(t).Export.Entries[0].Line
	_, err := ReadExport(io.MultiReader(strings.NewReader(line+"\n"), iotest.ErrReader(io.ErrUnexpectedEOF)))
	var ofLine LineError
	if !errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &ofLine) {
		t.Error(err)
	}
	if _, err := ReadExport(io.LimitReader(endless{}, 15<<20)); err == nil || err.Error() != "line 1 is not JSON" {
		t.Error(err) // it is read: it is only not an entry
	}
	if _, err = ReadExport(io.MultiReader(strings.NewReader(line+"\n"), io.LimitReader(endless{}, 17<<20))); !errors.As(err, &ofLine) ||
		err.Error() != "line 2 is longer than an entry" {
		t.Error(err)
	}
}

// endless is a file of one line that does not end.
type endless struct{}

func (endless) Read(into []byte) (int, error) {
	for i := range into {
		into[i] = 'x'
	}
	return len(into), nil
}

func TestEveryToolOfEitherKindOfServerHasAnActivity(t *testing.T) {
	for file, reads := range map[string][]string{
		"tool-list.json":         {"search_tickets", "search_knowledge", "get_ticket"},
		"tracker-tool-list.json": {"search_issues", "find_ready_issues", "get_issue", "check_change"},
	} {
		data, err := os.ReadFile("../../docs/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var list struct{ Tools []struct{ Name string } }
		if err := json.Unmarshal(data, &list); err != nil || len(list.Tools) < 4 {
			t.Fatal(err, "or too few tools in "+file)
		}
		for _, tool := range list.Tools {
			want := "Update"
			if slices.Contains(reads, tool.Name) {
				want = "Read"
				if strings.HasPrefix(tool.Name, "search") || strings.HasPrefix(tool.Name, "find") {
					want = "List"
				}
			}
			if got, _ := OCSF(AuditEntry{Tool: tool.Name}, "log", "v").Get("activity_name"); got != want {
				t.Errorf("%s: %v, not %s", tool.Name, got, want)
			}
		}
	}
}

func TestAPersonsDecisionIsNotAnAgentsWrite(t *testing.T) {
	event := OCSF(AuditEntry{Tool: ProposeChange, Session: DeskSession, Outcome: "refused"}, "log", "v")
	if got, _ := event.Get("activity_name"); got != "Other" {
		t.Error(got)
	}
}

func TestAnEventHasWhatOCSFRequires(t *testing.T) {
	entry := AuditEntry{Seq: 3, At: 1, Session: "s", User: "u", Tool: "t", ArgsHash: "a", Outcome: "o", Detail: "d", PrevHash: "p", EntryHash: "e"}
	event := OCSF(entry, "log", "v")
	var names []string
	for _, field := range event {
		names = append(names, field.Key)
	}
	for _, needed := range []string{"category_uid", "class_uid", "activity_id", "type_uid", "severity_id", "time", "metadata", "actor", "api", "src_endpoint"} {
		if !slices.Contains(names, needed) {
			t.Errorf("OCSF needs %s", needed)
		}
	}
}
