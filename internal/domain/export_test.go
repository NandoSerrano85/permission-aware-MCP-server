package domain

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

type exported struct {
	Export struct {
		Log     string
		Entries []struct{ Line, Event string }
	} `json:"audit_export"`
}

func recordedExport(t *testing.T) exported {
	t.Helper()
	data, err := os.ReadFile("../../evals/vectors.json")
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
	entries, err := ReadExport([]byte(strings.Join(lines, "\n") + "\n"))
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
		if got := (Format{SortKeys: true, Spaced: true}).Encode(OCSF(e, v.Log, "0.3.0")); got != v.Entries[i].Event {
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
		entries, err := ReadExport([]byte(c.text))
		if c.says == "" && (err != nil || len(entries) != 1) || c.says != "" && (err == nil || !strings.Contains(err.Error(), c.says)) {
			t.Errorf("%s: %d entries, %v", name, len(entries), err)
		}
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
