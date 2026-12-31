// Package servicenow is the ServiceNow backend, over the Table API.
//
// It is built from the Table API reference: GET /api/now/table/{table} with sysparm_query,
// sysparm_fields, sysparm_limit and sysparm_display_value, and PATCH
// /api/now/table/{table}/{sys_id}. It is tested against a stand-in transport, not a live
// instance, and sends what the Python server's adapter sends: evals/vectors.json holds the
// requests of both.
//
// Credentials are passed in by the caller, which reads them from the environment. They are
// in no log line, no error and nothing a value of this package prints as.
package servicenow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
)

const (
	summaryFields = "number,sys_id,short_description,state,assignment_group,priority,sys_mod_count"
	ticketFields  = summaryFields + ",description"
	articleFields = "number,short_description,text"
	incidents     = "/api/now/table/incident"
	articles      = "/api/now/table/kb_knowledge"
)

var hostSuffixes = []string{".service-now.com", ".servicenow.com"}

// InstanceBase is https://<host> for a ServiceNow instance address. Any other address is
// refused: credentials and tokens go to no other host.
func InstanceBase(instanceURL string) (string, error) {
	return httpcall.SiteBase(instanceURL, hostSuffixes, "SERVICENOW_INSTANCE_URL must be an https ServiceNow address")
}

// Options are for tests. The zero value is the network and the machine's clock.
type Options struct {
	Transport http.RoundTripper
	Clock     func() float64 // seconds since 1970
}

func (o Options) clock() func() float64 {
	if o.Clock != nil {
		return o.Clock
	}
	return func() float64 { return float64(time.Now().UnixMicro()) / 1e6 }
}

// signer puts an account's credentials on a request.
type signer interface {
	// sign returns what it signed with. refused is what an earlier attempt was signed with
	// and the instance turned away, or "".
	sign(request *http.Request, refused string) (used string, err error)
	// renews says whether signing again after a refusal could go better.
	renews() bool
	close()
}

// account is one shared integration account, sent with every request (basic authentication).
type account struct{ user, password string }

func (a account) sign(request *http.Request, _ string) (string, error) {
	request.SetBasicAuth(a.user, a.password)
	return "", nil
}
func (account) renews() bool { return false }
func (account) close()       {}

// Backend reads incidents and knowledge articles, and applies one approved change.
type Backend struct {
	base   string
	client *http.Client
	signer signer
	clock  func() float64
}

var _ ports.TicketBackend = (*Backend)(nil)

// New connects with the shared integration account.
func New(instanceURL, user, password string, options Options) (*Backend, error) {
	base, err := InstanceBase(instanceURL)
	if err != nil {
		return nil, err
	}
	if user == "" || password == "" {
		return nil, ports.BackendError("SERVICENOW_USER and SERVICENOW_PASSWORD must both be set")
	}
	return &Backend{base, httpcall.NewClient(options.Transport), account{user, password}, options.clock()}, nil
}

// String hides everything, so that a Backend printed by mistake shows nothing.
func (b *Backend) String() string { return "ServiceNowBackend(<instance and credentials hidden>)" }

// GoString is String, for %#v.
func (b *Backend) GoString() string { return b.String() }

// Close lets go of the connections.
func (b *Backend) Close() error {
	b.client.CloseIdleConnections()
	b.signer.close()
	return nil
}

// TicketNumber is a ticket number as ServiceNow writes it.
func (b *Backend) TicketNumber(text string) (string, error) { return domain.TicketNumber(text) }

// CheckNote accepts any note: a journal field stores it as it reads.
func (b *Backend) CheckNote(string) error { return nil }

// CheckChange accepts any change: ServiceNow has no listed transitions to check.
func (b *Backend) CheckChange(context.Context, domain.Ticket, domain.Change) error { return nil }

// call sends one request to a table and returns the result of the answer, in a span that
// names the table and nothing after it.
func (b *Backend) call(ctx context.Context, method, path string, query url.Values, body []byte) (_ any, err error) {
	table, _, _ := strings.Cut(strings.TrimPrefix(path, "/api/now/table/"), "/")
	_, span := telemetry.Start(ctx, "ServiceNow "+method+" "+table, telemetry.Client,
		telemetry.Text("http.request.method", method), telemetry.Text("ticketmcp.servicenow.table", table))
	defer func() { span.Close(err) }()
	send := func(refused string) (httpcall.Answer, string, error) {
		var content *strings.Reader
		if body != nil {
			content = strings.NewReader(string(body))
		}
		request, err := newRequest(method, b.base+path+"?"+query.Encode(), content)
		if err != nil {
			return httpcall.Answer{}, "", err
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		used, err := b.signer.sign(request, refused)
		if err != nil {
			return httpcall.Answer{}, "", err
		}
		answer, err := httpcall.Do(b.client, request, httpcall.LongestAnswer)
		return answer, used, err
	}
	answer, used, err := send("")
	if err == nil && answer.Status == http.StatusUnauthorized && b.signer.renews() {
		// Revoked, or expired early: one new token and one more try.
		answer, _, err = send(used)
	}
	if err != nil {
		return nil, err
	}
	span.Set(telemetry.Number("http.response.status_code", answer.Status))
	if err := httpcall.Refused(answer, b.clock()); err != nil {
		return nil, err
	}
	decoded, err := answer.JSON()
	object, isObject := decoded.(domain.Object)
	if err != nil || !isObject {
		return nil, httpcall.Unexpected
	}
	// With no result this is nil, which no caller takes for rows or for a record.
	result, _ := object.Get("result")
	return result, nil
}

// newRequest makes a request that asks for JSON and names this program, not the library.
func newRequest(method, address string, body *strings.Reader) (*http.Request, error) {
	var (
		request *http.Request
		err     error
	)
	if body == nil {
		request, err = http.NewRequest(method, address, nil)
	} else {
		request, err = http.NewRequest(method, address, body)
	}
	if err != nil { // which would hold the address
		return nil, ports.BackendError("ticketing system unreachable (InvalidURL)")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "ticket-mcp")
	return request, nil
}

// rows is a result that lists records.
func rows(result any) ([]domain.Object, error) {
	list, isList := result.([]any)
	if !isList {
		return nil, httpcall.Unexpected
	}
	found := make([]domain.Object, 0, len(list))
	for _, item := range list {
		row, isObject := item.(domain.Object)
		if !isObject {
			return nil, httpcall.Unexpected
		}
		found = append(found, row)
	}
	return found, nil
}

// reader reads fields of one record, and remembers whether any was of a kind that is not
// text.
type reader struct {
	row domain.Object
	odd bool
}

// text is a field as text. With sysparm_display_value=true a reference field arrives as
// {"display_value": ...}; a field that is missing or null reads as "".
func (r *reader) text(name string) string {
	value, _ := r.row.Get(name)
	if reference, isObject := value.(domain.Object); isObject {
		shown, _ := reference.Get("display_value")
		if isEmpty(shown) {
			return ""
		}
		value = shown
	}
	switch value := value.(type) {
	case nil:
		return ""
	case string:
		return value
	case json.Number:
		return value.String()
	case bool:
		if value {
			return "True" // as the Python server writes one
		}
		return "False"
	}
	r.odd = true // a list, or a record inside a record
	return ""
}

// isEmpty reports what Python takes for false: the Python server reads such a display
// value as no value.
func isEmpty(value any) bool {
	switch value := value.(type) {
	case nil:
		return true
	case string:
		return value == ""
	case bool:
		return !value
	case json.Number:
		number, err := value.Float64()
		return err == nil && number == 0
	case []any:
		return len(value) == 0
	case domain.Object:
		return len(value) == 0
	}
	return false
}

func ticket(row domain.Object) (domain.Ticket, error) {
	r := reader{row: row}
	made := domain.Ticket{
		Number: r.text("number"), SysID: r.text("sys_id"), ShortDescription: r.text("short_description"),
		Description: r.text("description"), State: r.text("state"), AssignmentGroup: r.text("assignment_group"),
		Priority: r.text("priority"), Version: r.text("sys_mod_count"),
	}
	if r.odd {
		return domain.Ticket{}, httpcall.Unexpected
	}
	return made, nil
}

func (b *Backend) incidents(ctx context.Context, query string, limit int, fields string, offset int) ([]domain.Ticket, error) {
	params := url.Values{
		"sysparm_query": {query}, "sysparm_fields": {fields}, "sysparm_limit": {strconv.Itoa(limit)},
		"sysparm_display_value": {"true"},
	}
	if offset != 0 {
		params.Set("sysparm_offset", strconv.Itoa(offset))
	}
	result, err := b.call(ctx, http.MethodGet, incidents, params, nil)
	if err != nil {
		return nil, err
	}
	found, err := rows(result)
	if err != nil {
		return nil, err
	}
	tickets := make([]domain.Ticket, 0, len(found))
	for _, row := range found {
		read, err := ticket(row)
		if err != nil {
			return nil, err
		}
		tickets = append(tickets, read)
	}
	return tickets, nil
}

// SearchTickets asks for tickets of the caller's groups only, in an order that is total.
func (b *Backend) SearchTickets(ctx context.Context, text string, limit int, groups []string, offset int) ([]domain.Ticket, error) {
	if len(groups) == 0 {
		return []domain.Ticket{}, nil // never a query with no group filter
	}
	// text has passed domain.SearchTerm and groups come from the scope file, which refuses
	// "^", so neither holds a separator. "^OR" binds to the condition before it: text AND
	// (group OR group).
	allowed := make([]string, len(groups))
	for i, group := range groups {
		allowed[i] = "assignment_group.name=" + group
	}
	// Pages are cut with sysparm_offset. sys_id breaks ties between tickets updated in the
	// same second, so the order, and so what an offset points at, is total. A ticket updated
	// between two pages moves to the front, and the next page may repeat one ticket; the
	// group filter still applies to every page.
	query := "short_descriptionLIKE" + text + "^" + strings.Join(allowed, "^OR") + "^ORDERBYDESCsys_updated_on^ORDERBYsys_id"
	return b.incidents(ctx, query, limit, summaryFields, offset)
}

// GetTicket returns nil for a ticket that does not exist.
func (b *Backend) GetTicket(ctx context.Context, number string) (*domain.Ticket, error) {
	found, err := b.incidents(ctx, "number="+number, 1, ticketFields, 0)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

// SearchKnowledge reads published articles only.
func (b *Backend) SearchKnowledge(ctx context.Context, text string, limit int) ([]domain.Article, error) {
	result, err := b.call(ctx, http.MethodGet, articles, url.Values{
		"sysparm_query":  {"workflow_state=published^short_descriptionLIKE" + text},
		"sysparm_fields": {articleFields}, "sysparm_limit": {strconv.Itoa(limit)},
	}, nil)
	if err != nil {
		return nil, err
	}
	found, err := rows(result)
	if err != nil {
		return nil, err
	}
	read := make([]domain.Article, 0, len(found))
	for _, row := range found {
		r := reader{row: row}
		read = append(read, domain.Article{Number: r.text("number"), Title: r.text("short_description"), Text: r.text("text")})
		if r.odd {
			return nil, httpcall.Unexpected
		}
	}
	return read, nil
}

// isID reports whether text can be a record's sys_id. ServiceNow makes one of 32 letters
// and digits; an admin who sets one by hand, on an import, may write another, so a hyphen
// and an underscore pass too. An id came from ServiceNow, not from a request; it goes into
// a path and a query all the same, where any other character could mean something.
func isID(text string) bool {
	for _, r := range text {
		if !('0' <= r && r <= '9' || 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || r == '-' || r == '_') {
			return false
		}
	}
	return text != ""
}

// UpdateTicket writes the approved fields and no other.
func (b *Backend) UpdateTicket(ctx context.Context, target domain.Ticket, change domain.Change) (domain.Ticket, error) {
	var body domain.Object
	if change.WorkNote != nil {
		body = body.Set("work_notes", *change.WorkNote)
	}
	if change.State != nil {
		body = body.Set("state", *change.State)
	}
	if body == nil {
		body = domain.Object{}
	}
	if !isID(target.SysID) {
		return domain.Ticket{}, httpcall.Unexpected
	}
	result, err := b.call(ctx, http.MethodPatch, incidents+"/"+target.SysID, url.Values{
		"sysparm_fields": {ticketFields}, "sysparm_display_value": {"true"}, "sysparm_input_display_value": {"true"},
	}, []byte(domain.Result.Encode(body)))
	if err != nil {
		return domain.Ticket{}, err
	}
	row, isObject := result.(domain.Object)
	if !isObject {
		return domain.Ticket{}, httpcall.Unexpected
	}
	return ticket(row)
}

// ReadBack reads the ticket afresh, with its work notes. With display values on, the Table
// API returns a journal field such as work_notes as one text holding every entry, each
// under its own header; with them off it returns no journal text. The incident's own read
// access is enough.
func (b *Backend) ReadBack(ctx context.Context, target domain.Ticket, marker string) (*domain.AfterWrite, error) {
	if !isID(target.SysID) {
		return nil, httpcall.Unexpected
	}
	result, err := b.call(ctx, http.MethodGet, incidents, url.Values{
		"sysparm_query": {"sys_id=" + target.SysID}, "sysparm_fields": {ticketFields + ",work_notes"},
		"sysparm_limit": {"1"}, "sysparm_display_value": {"true"},
	}, nil)
	if err != nil {
		return nil, err
	}
	found, err := rows(result)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	read, err := ticket(found[0])
	if err != nil {
		return nil, err
	}
	notes := reader{row: found[0]}
	journal := notes.text("work_notes")
	if notes.odd {
		return nil, httpcall.Unexpected
	}
	return &domain.AfterWrite{Ticket: read, NoteFound: strings.Contains(journal, marker)}, nil
}
