package domain

// The audit log in two portable forms: its own JSON lines, and OCSF for a SIEM. The first
// carries every field the hash chain covers, so that an export can be verified away from
// the server. The second is one API Activity event (class 6003) for each entry, with both
// chain hashes under "unmapped". Neither holds more than the log does: arguments are
// already hashes.

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	ocsfVersion = "1.10.0"
	apiActivity = 6003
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

// ReadExport is the entries back from a file of ExportLine's. Blank lines are skipped. An
// error names the line. Whether the entries are the ones that were logged is for
// FirstBrokenLink to say, so nothing is read here as other than what is written: text that
// Go would quietly repair is refused.
func ReadExport(data []byte) ([]AuditEntry, error) {
	var entries []AuditEntry
	text := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(data))
	number := 0
	for line := range strings.SplitSeq(text, "\n") {
		number++
		if Strip(line) == "" {
			continue
		}
		entry, err := readLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d %w", number, err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func readLine(line string) (entry AuditEntry, err error) {
	if !utf8.ValidString(line) || LoneSurrogate([]byte(line)) {
		return entry, errors.New("is not JSON")
	}
	value, err := Decode([]byte(line))
	if err != nil {
		return entry, errors.New("is not JSON")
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
	if !known {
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
