package domain

// The audit log in two portable forms: its own JSON lines, and OCSF for a SIEM. The first
// carries every field the hash chain covers, so that an export can be verified away from
// the server. The second is one API Activity event (class 6003) for each entry, with both
// chain hashes under "unmapped". Neither holds more than the log does: arguments are
// already hashes.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	ocsfVersion = "1.10.0"
	apiActivity = 6003
	// No server writes an entry of more than a few thousand characters.
	longestLine = 16 << 20
)

// The fields of an entry that are text, in the order entryText returns them.
var textFields = []string{"session", "user", "tool", "args_hash", "outcome", "detail", "prev_hash", "entry_hash"}

func entryText(e *AuditEntry) []*string {
	return []*string{&e.Session, &e.User, &e.Tool, &e.ArgsHash, &e.Outcome, &e.Detail, &e.PrevHash, &e.EntryHash}
}

// ExportLine is one entry as a JSON line that holds every field.
func ExportLine(e AuditEntry) string {
	line := Object{{"seq", e.Seq}, {"at", e.At}}
	for i, value := range entryText(&e) {
		line = append(line, Field{textFields[i], *value})
	}
	return Format{SortKeys: true}.Encode(line)
}

// LineError is a line of an export that is not an entry, and says which and why.
type LineError string

func (e LineError) Error() string { return string(e) }

// ReadExport is the entries back from a file of ExportLine's, read a line at a time. Blank
// lines are skipped. A line that is not an entry is a LineError; any other error is the
// file's. Whether the entries are the ones that were logged is for FirstBrokenLink to say, so
// nothing is read here as other than what is written: text that Go would quietly repair is
// refused.
func ReadExport(file io.Reader) ([]AuditEntry, error) {
	var entries []AuditEntry
	lines := bufio.NewScanner(file)
	lines.Buffer(nil, longestLine)
	lines.Split(anyLineEnd)
	number := 1
	for ; lines.Scan(); number++ {
		line := lines.Text()
		if Strip(line) == "" {
			continue
		}
		entry, err := readLine(line)
		if err != nil {
			return nil, LineError(fmt.Sprintf("line %d %v", number, err))
		}
		entries = append(entries, entry)
	}
	if errors.Is(lines.Err(), bufio.ErrTooLong) {
		return nil, LineError(fmt.Sprintf("line %d is longer than an entry", number))
	}
	return entries, lines.Err()
}

// anyLineEnd splits after "\n", "\r\n" and "\r", as Python does.
func anyLineEnd(data []byte, atEnd bool) (advance int, line []byte, err error) {
	at := bytes.IndexAny(data, "\r\n")
	switch {
	case at < 0 && atEnd && len(data) > 0:
		return len(data), data, nil
	case at < 0, data[at] == '\r' && at+1 == len(data) && !atEnd: // a "\n" may follow
		return 0, nil, nil
	case data[at] == '\r' && at+1 < len(data) && data[at+1] == '\n':
		return at + 2, data[:at], nil
	}
	return at + 1, data[:at], nil
}

// DecodeRecord reads JSON that is evidence: an entry of an export, or a checkpoint. What
// could be read in two ways is refused, such as a name that is given twice. An error goes
// on from the name of what was read, as in "line 3 is not JSON".
func DecodeRecord(data []byte) (any, error) {
	if !utf8.Valid(data) || LoneSurrogate(data) {
		return nil, errors.New("is not JSON")
	}
	value, err := decodeOnce(data)
	if err != nil && !errors.Is(err, errNamedTwice) {
		err = errors.New("is not JSON")
	}
	return value, err
}

func readLine(line string) (entry AuditEntry, err error) {
	value, err := DecodeRecord([]byte(line))
	if err != nil {
		return entry, err
	}
	body, ok := value.(Object)
	if !ok || len(body) != len(textFields)+2 {
		return entry, errors.New("is not an audit entry")
	}
	for _, field := range body {
		if field.Key != "seq" && field.Key != "at" && !slices.Contains(textFields, field.Key) {
			return entry, errors.New("is not an audit entry")
		}
	}
	seq, _ := body.Get("seq")
	at, _ := body.Get("at")
	var seqOK, atOK bool
	entry.Seq, seqOK = wholeNumber(seq)
	entry.At, atOK = exportedTime(at)
	if !seqOK || !atOK {
		return entry, errors.New("has a seq or time of the wrong type")
	}
	for i, target := range entryText(&entry) {
		value, _ := body.Get(textFields[i])
		if *target, ok = value.(string); !ok {
			return entry, errors.New("has a field of the wrong type")
		}
	}
	return entry, nil
}

func wholeNumber(value any) (int, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(string(number))
	return n, err == nil
}

// exportedTime reads a time as ExportLine writes one, with a point or an exponent. The hash
// is over the text: 5 and 5.0 are two different entries, and no log holds the first.
func exportedTime(value any) (float64, bool) {
	number, ok := value.(json.Number)
	if !ok || !strings.ContainsAny(string(number), ".eE") {
		return 0, false
	}
	at, err := strconv.ParseFloat(string(number), 64)
	return at, err == nil
}

// DeskSession is the session that people's decisions on proposals are logged under.
const DeskSession = "desk"

type named struct {
	id   int
	name string
}

var (
	otherActivity = named{99, "Other"}
	activities    = map[string]named{
		"search_tickets":   {5, "List"},
		"search_knowledge": {5, "List"},
		"get_ticket":       {2, "Read"},
		WriteTool:          {3, "Update"},
		// Those of a server for the issue tracker.
		"search_issues":     {5, "List"},
		"find_ready_issues": {5, "List"},
		"get_issue":         {2, "Read"},
		"check_change":      {2, "Read"},
		"claim_issue":       {3, "Update"},
		"release_issue":     {3, "Update"},
		"add_comment":       {3, "Update"},
		"submit_for_review": {3, "Update"},
		"ask_person":        {3, "Update"},
		"propose_change":    {3, "Update"},
	}
	// "committing", a write that starts, and "alert" are neither.
	succeeded = []string{"allowed", "previewed", "committed", "repeated", "approved", "approval-recorded", "changed", "push-sent"}
	failed    = []string{"denied", "refused", "error", "push-failed"}
	// Refusals and alerts are worth a look, errors more so.
	severities = map[string]named{"denied": {3, "Medium"}, "refused": {3, "Medium"}, "alert": {3, "Medium"}, "error": {4, "High"}}
)

// OCSF is one entry of the log that is called log as an OCSF API Activity event. version is
// this server's.
func OCSF(e AuditEntry, log, version string) Object {
	activity, known := activities[e.Tool]
	if !known || e.Session == DeskSession { // a person's decision, logged under the tool it is about
		activity = otherActivity
	}
	status := named{99, "Other"}
	switch {
	case slices.Contains(succeeded, e.Outcome):
		status = named{1, "Success"}
	case slices.Contains(failed, e.Outcome):
		status = named{2, "Failure"}
	}
	severity, known := severities[e.Outcome]
	if !known {
		severity = named{1, "Informational"}
	}
	return Object{
		{"category_uid", 6},
		{"category_name", "Application Activity"},
		{"class_uid", apiActivity},
		{"class_name", "API Activity"},
		{"activity_id", activity.id},
		{"activity_name", activity.name},
		{"type_uid", apiActivity*100 + activity.id},
		{"type_name", "API Activity: " + activity.name},
		{"severity_id", severity.id},
		{"severity", severity.name},
		{"status_id", status.id},
		{"status", status.name},
		{"status_detail", e.Outcome},
		{"time", int64(math.RoundToEven(e.At * 1000))},
		{"message", e.Detail},
		{"metadata", Object{
			{"version", ocsfVersion},
			{"log_name", log},
			{"product", Object{{"name", "ticket-mcp"}, {"vendor_name", "ticket-mcp"}, {"version", version}}},
		}},
		{"actor", Object{{"user", Object{{"name", e.User}}}, {"session", Object{{"uid", e.Session}}}}},
		// The server knows a client only by its session: no address is recorded.
		{"src_endpoint", Object{{"uid", e.Session}}},
		{"api", Object{{"operation", e.Tool}, {"request", Object{{"uid", log + ":" + strconv.Itoa(e.Seq)}}}}},
		{"unmapped", Object{
			{"seq", e.Seq}, {"args_hash", e.ArgsHash}, {"outcome", e.Outcome},
			{"prev_hash", e.PrevHash}, {"entry_hash", e.EntryHash},
		}},
	}
}
