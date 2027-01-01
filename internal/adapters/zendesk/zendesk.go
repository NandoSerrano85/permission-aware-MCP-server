// Package zendesk is the Zendesk Support and Help Center backend, over their REST APIs.
//
// A ticket's number is its id and its assignment group is its group's name. A change is one
// PUT: a private comment and, if asked, a status, sent with safe_update and the updated_at
// the preview saw, so Zendesk itself refuses a ticket that has moved on. The note is sent
// as escaped, preformatted HTML, so markdown or HTML in it stays text.
//
// Zendesk's new OAuth tokens expire, so the server can be given an OAuth client's id and
// secret and fetch its own.
//
// It is built from Zendesk's API reference and tested against a stand-in transport, not a
// live account, and sends what the Python server's adapter sends: recorded/vectors.json holds
// the requests of both.
//
// Credentials are passed in by the caller, which reads them from the environment. They are
// in no log line, no error and nothing a value of this package prints as.
package zendesk

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

const (
	pageSize = 100
	// Zendesk's search returns no more.
	maxSearchResults = 1000
	maxGroupPages    = 50
	// How long group names are kept.
	groupSeconds = 300
	// What a token is asked for, and how long it is asked to last.
	scopes       = "read tickets:write"
	tokenSeconds = 3600
	// A token is fetched again this long before it ends.
	tokenMargin = 60
	// More than any token answer is.
	longestTokenAnswer = 64 << 10
	// System is what the ticketing system is called in a message.
	System = "Zendesk"
)

// A ticket's id as people write one, and as it goes into a path.
var ticketID = regexp.MustCompile(`^[1-9][0-9]{0,11}$`)

// Options are the settings that are not always given, and what tests replace. The zero
// value is an account with a token of its own, the network and the machine's clock.
type Options struct {
	// ClientID and ClientSecret are an OAuth client's, given in place of a token: the
	// server then fetches its own tokens.
	ClientID     string
	ClientSecret string
	Transport    http.RoundTripper
	Clock        func() float64 // seconds since 1970
}

// Backend reads tickets and articles, and applies one approved change.
type Backend struct {
	caller *httpcall.Caller
	clock  func() float64

	mu          sync.Mutex
	groups      map[int64]string // id to name
	groupsRead  *float64         // when, or nil for never
	noSuchGroup map[int64]struct{}
}

var _ ports.TicketBackend = (*Backend)(nil)

// New connects as one account. Any address that is not Zendesk's is refused: the account's
// token, or the client's secret, goes to no other host.
func New(siteURL, oauthToken string, options Options) (*Backend, error) {
	base, err := httpcall.SiteBase(siteURL, []string{".zendesk.com"}, "ZENDESK_URL must be an https zendesk.com address")
	if err != nil {
		return nil, err
	}
	id, secret := options.ClientID != "", options.ClientSecret != ""
	if (oauthToken != "") == (id || secret) || id != secret {
		return nil, ports.BackendError("set ZENDESK_CLIENT_ID and ZENDESK_CLIENT_SECRET, or ZENDESK_OAUTH_TOKEN, not both")
	}
	clock := options.Clock
	if clock == nil {
		clock = func() float64 { return float64(time.Now().UnixMicro()) / 1e6 }
	}
	client := httpcall.NewClient(options.Transport)
	sign := httpcall.Bearer(oauthToken)
	if oauthToken == "" {
		sign = (&clientCredentials{
			id: options.ClientID, secret: options.ClientSecret, address: base + "/oauth/tokens", client: client, clock: clock,
		}).sign
	}
	return &Backend{
		caller: &httpcall.Caller{System: System, Base: base, Client: client, Sign: sign, Clock: clock},
		clock:  clock, noSuchGroup: map[int64]struct{}{},
	}, nil
}

// String hides everything, so that a Backend printed by mistake shows nothing.
func (b *Backend) String() string { return "ZendeskBackend(<address and credentials hidden>)" }

// GoString is String, for %#v.
func (b *Backend) GoString() string { return b.String() }

// Retrying sets who is asked, after a call fails, whether to make it once more; nil is no
// one, and each call is then made once. It is for the check at startup, and must be nil
// again before a call is made for a user.
func (b *Backend) Retrying(again func(err error, try int) bool) { b.caller.Again = again }

// Close lets go of the connections.
func (b *Backend) Close() error {
	b.caller.Client.CloseIdleConnections()
	return nil
}

// Fit is what Zendesk understands of what a scope file can name: its statuses and
// priorities are the same in every account, and it takes only some statuses for a ticket
// that exists.
func (b *Backend) Fit() domain.Fit {
	return domain.Fit{
		States:         domain.NamesOf("new", "open", "pending", "hold", "solved", "closed"),
		SettableStates: domain.NamesOf("open", "pending", "hold", "solved"),
		Priorities:     domain.NamesOf("low", "normal", "high", "urgent"),
	}
}

// clientCredentials is a token fetched with the client's own id and secret, and fetched
// again shortly before it ends or when Zendesk refuses it.
type clientCredentials struct {
	id, secret string
	address    string
	client     *http.Client
	clock      func() float64

	mu    sync.Mutex
	token string
	until float64
}

// String hides everything.
func (c *clientCredentials) String() string { return "<credentials hidden>" }

// GoString is String, for %#v.
func (c *clientCredentials) GoString() string { return c.String() }

// sign is an httpcall.Sign.
func (c *clientCredentials) sign(request *http.Request, refused string) (string, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fresh := false
	switch {
	case refused != "":
		// Another call may have fetched a new one by now.
		if c.token == refused {
			if err := c.fetch(); err != nil {
				return "", false, err
			}
		}
		fresh = true
	case c.token == "" || c.clock() >= c.until:
		if err := c.fetch(); err != nil {
			return "", false, err
		}
		fresh = true
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	// A token just fetched that is refused would be refused again.
	return c.token, !fresh, nil
}

// lifetime is how many seconds a token answer says the token lasts, read as Python's
// float() reads what JSON holds.
func lifetime(value any) (float64, error) {
	if !httpcall.Truthy(value) {
		return tokenSeconds, nil
	}
	switch value := value.(type) {
	case bool:
		return 1, nil
	case float64: // not a number
		return value, nil
	case json.Number:
		seconds, err := value.Float64()
		if err != nil && (!math.IsInf(seconds, 0) || !strings.ContainsAny(string(value), ".eE")) {
			return 0, httpcall.Unexpected
		}
		return seconds, nil
	case string:
		if seconds, isNumber := httpcall.Float(value); isNumber {
			return seconds, nil
		}
	}
	return 0, httpcall.Unexpected
}

func (c *clientCredentials) fetch() error {
	body := domain.Object{}.Set("grant_type", "client_credentials").Set("client_id", c.id).
		Set("client_secret", c.secret).Set("scope", scopes).Set("expires_in", tokenSeconds)
	request, err := httpcall.NewRequest(http.MethodPost, c.address, []byte(domain.Result.Encode(body)))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	answer, err := httpcall.Do(c.client, request, longestTokenAnswer)
	if err != nil {
		return err
	}
	if answer.Status == http.StatusTooManyRequests {
		return &ports.RateLimitedError{RetryAfter: httpcall.RetryAfter(answer.Header.Get("Retry-After"), c.clock())}
	}
	if answer.Status != http.StatusOK && answer.Status != http.StatusCreated {
		return ports.BackendError("ticketing system gave no token for the OAuth client (HTTP " +
			strconv.Itoa(answer.Status) + ")")
	}
	decoded, err := answer.JSON()
	if err != nil {
		return httpcall.Unexpected
	}
	var r httpcall.Reader
	token, isText := r.Item(decoded, "access_token").(string)
	lasts, err := lifetime(r.Get(decoded, "expires_in"))
	if r.Err() != nil || err != nil || !isText || token == "" {
		return httpcall.Unexpected
	}
	c.token, c.until = token, c.clock()+lasts-tokenMargin
	return nil
}

// TicketNumber is a ticket's id, with or without the "#" people write before one.
func (b *Backend) TicketNumber(text string) (string, error) {
	number := strings.TrimPrefix(domain.Strip(text), "#")
	if !ticketID.MatchString(number) {
		return "", domain.InvalidInput("ticket number must be a ticket id, such as 1234")
	}
	return number, nil
}

// CheckNote refuses a note that holds a placeholder. Zendesk may fill its placeholders in,
// so the ticket would hold something the operator never saw. Escaping does not touch them.
func (b *Backend) CheckNote(note string) error {
	if strings.Contains(note, "{{") || strings.Contains(note, "{%") {
		return domain.InvalidInput("work note may not contain {{ or {% in this ticketing system")
	}
	return nil
}

// get reads from path. operation names the call in a trace, which never holds the path.
func (b *Backend) get(ctx context.Context, operation, path string, query url.Values, missingIsNil bool) (any, error) {
	return b.caller.JSON(ctx, operation, http.MethodGet, path, query, nil, missingIsNil)
}

// whole is an id as Zendesk writes one: a whole number, and not text that holds one.
func whole(value any) (int64, error) {
	number, isNumber := value.(json.Number)
	if !isNumber {
		return 0, httpcall.Unexpected
	}
	id, err := strconv.ParseInt(string(number), 10, 64)
	if err != nil {
		return 0, httpcall.Unexpected
	}
	return id, nil
}

// groupNames is group id to name, read again when old or when missing is new to it. An id
// that a fresh read did not explain, such as a deleted group's, is not asked twice.
func (b *Backend) groupNames(ctx context.Context, missing *int64) (map[int64]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if fresh := b.groupsRead != nil && b.clock()-*b.groupsRead < groupSeconds; !fresh {
		clear(b.noSuchGroup)
	} else {
		known := missing == nil
		if !known {
			_, named := b.groups[*missing]
			_, gone := b.noSuchGroup[*missing]
			known = named || gone
		}
		if known {
			return b.groups, nil
		}
	}
	names := map[int64]string{}
	for number := 1; number <= maxGroupPages; number++ {
		page, err := b.get(ctx, "groups", "/api/v2/groups", url.Values{
			"per_page": {strconv.Itoa(pageSize)}, "page": {strconv.Itoa(number)},
		}, false)
		if err != nil {
			return nil, err
		}
		var r httpcall.Reader
		for _, group := range r.List(r.Item(page, "groups")) {
			id, err := whole(r.Item(group, "id"))
			name := r.StrOf(group, "name")
			if r.Err() != nil || err != nil {
				return nil, httpcall.Unexpected
			}
			names[id] = name
		}
		more := httpcall.Truthy(r.Get(page, "next_page"))
		if r.Err() != nil {
			return nil, r.Err()
		}
		if !more {
			break
		}
	}
	now := b.clock()
	b.groups, b.groupsRead = names, &now
	if missing != nil {
		if _, named := names[*missing]; !named {
			b.noSuchGroup[*missing] = struct{}{}
		}
	}
	return names, nil
}

func (b *Backend) ticket(ctx context.Context, row any) (domain.Ticket, error) {
	var r httpcall.Reader
	name := ""
	if group := r.Get(row, "group_id"); r.Err() == nil && group != nil {
		id, err := whole(group)
		if err != nil {
			return domain.Ticket{}, err
		}
		names, err := b.groupNames(ctx, &id)
		if err != nil {
			return domain.Ticket{}, err
		}
		name = names[id]
	}
	id, err := whole(r.Item(row, "id"))
	read := domain.Ticket{
		Number: strconv.FormatInt(id, 10), SysID: strconv.FormatInt(id, 10),
		ShortDescription: r.TextOf(row, "subject"), Description: r.TextOf(row, "description"),
		State: r.StrOf(row, "status"), AssignmentGroup: name,
		Priority: r.TextOf(row, "priority"), Version: r.StrOf(row, "updated_at"),
	}
	if r.Err() != nil || err != nil {
		return domain.Ticket{}, httpcall.Unexpected
	}
	return read, nil
}

// CheckChange refuses nothing: Zendesk takes any of its settable statuses from any other.
func (b *Backend) CheckChange(context.Context, domain.Ticket, domain.Change) error { return nil }

// DescribeSite says which of the scope file's groups Zendesk does not have. Its states and
// priorities are fixed, and checked without asking.
func (b *Backend) DescribeSite(groups []string, _ bool) (domain.Site, error) {
	names, err := b.groupNames(context.Background(), nil)
	if err != nil {
		return domain.Site{}, err
	}
	has := map[string]bool{}
	for _, name := range names {
		has[name] = true
	}
	site := domain.Site{BadGroups: map[string]string{}}
	for _, group := range groups {
		if !has[group] {
			site.BadGroups[group] = "is not a group"
		}
	}
	return site, nil
}

// SearchTickets asks for tickets of the caller's groups only.
func (b *Backend) SearchTickets(ctx context.Context, text string, limit int, groups []string, offset int) ([]domain.Ticket, error) {
	words := domain.SearchWords(text)
	if len(groups) == 0 || words == "" || offset >= maxSearchResults {
		return []domain.Ticket{}, nil
	}
	names, err := b.groupNames(ctx, nil)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for id, name := range names {
		if slices.Contains(groups, name) {
			ids = append(ids, id)
		}
	}
	// With no group of the user's to name, there is nothing to search: a query without one
	// would search them all. Repeating "group:" means any of them.
	if len(ids) == 0 {
		return []domain.Ticket{}, nil
	}
	slices.Sort(ids)
	parts := []string{"type:ticket"}
	for _, id := range ids {
		parts = append(parts, "group:"+strconv.FormatInt(id, 10))
	}
	query := strings.Join(append(parts, `subject:"`+words+`"`), " ")
	end := min(offset+max(limit, 0), maxSearchResults)
	first := offset / pageSize
	var rows []any
	for number := first + 1; number <= (end+pageSize-1)/pageSize; number++ {
		page, err := b.get(ctx, "search", "/api/v2/search", url.Values{
			"query": {query}, "sort_by": {"updated_at"}, "sort_order": {"desc"},
			"per_page": {strconv.Itoa(pageSize)}, "page": {strconv.Itoa(number)},
		}, false)
		if err != nil {
			return nil, err
		}
		var r httpcall.Reader
		rows = append(rows, r.List(r.Item(page, "results"))...)
		more := httpcall.Truthy(r.Get(page, "next_page"))
		if r.Err() != nil {
			return nil, r.Err()
		}
		if !more {
			break
		}
	}
	from, to := offset-first*pageSize, end-first*pageSize
	tickets := []domain.Ticket{}
	for _, row := range rows[min(from, len(rows)):min(to, len(rows))] {
		read, err := b.ticket(ctx, row)
		if err != nil {
			return nil, err
		}
		tickets = append(tickets, read)
	}
	return tickets, nil
}

// GetTicket returns nil for a ticket that does not exist, or that the account cannot see.
func (b *Backend) GetTicket(ctx context.Context, number string) (*domain.Ticket, error) {
	if !ticketID.MatchString(number) { // it goes into the path
		return nil, httpcall.Unexpected
	}
	found, err := b.get(ctx, "ticket", "/api/v2/tickets/"+number, nil, true)
	if err != nil || found == nil {
		return nil, err
	}
	row, err := httpcall.Item(found, "ticket")
	if err != nil {
		return nil, err
	}
	read, err := b.ticket(ctx, row)
	if err != nil {
		return nil, err
	}
	return &read, nil
}

// SearchKnowledge gives the published articles that match, as text.
func (b *Backend) SearchKnowledge(ctx context.Context, text string, limit int) ([]domain.Article, error) {
	words := domain.SearchWords(text)
	if words == "" {
		return []domain.Article{}, nil
	}
	page, err := b.get(ctx, "knowledge", "/api/v2/help_center/articles/search",
		url.Values{"query": {words}, "per_page": {strconv.Itoa(limit)}}, false)
	if err != nil {
		return nil, err
	}
	var r httpcall.Reader
	articles := []domain.Article{}
	for _, row := range r.List(r.Item(page, "results")) {
		if httpcall.Truthy(r.Get(row, "draft")) {
			continue
		}
		articles = append(articles, domain.Article{
			Number: r.StrOf(row, "id"), Title: r.TextOf(row, "title"), Text: ArticleText(r.TextOf(row, "body")),
		})
	}
	if r.Err() != nil {
		return nil, r.Err()
	}
	return articles[:min(max(limit, 0), len(articles))], nil
}

// escape is Python's html.escape: the note as text inside HTML.
var escape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;")

// UpdateTicket writes the note and the status in one request.
func (b *Backend) UpdateTicket(ctx context.Context, target domain.Ticket, change domain.Change) (domain.Ticket, error) {
	body := domain.Object{}.Set("safe_update", true).Set("updated_stamp", target.Version)
	if change.WorkNote != nil {
		if err := b.CheckNote(*change.WorkNote); err != nil {
			return domain.Ticket{}, err
		}
		// Preformatted, so indentation and spacing read as they were approved. "public" is
		// said every time: left out, a comment takes the ticket's first one's setting.
		body = body.Set("comment", domain.Object{}.
			Set("html_body", "<pre>"+escape.Replace(*change.WorkNote)+"</pre>").Set("public", false))
	}
	if change.State != nil {
		body = body.Set("status", *change.State)
	}
	if !ticketID.MatchString(target.SysID) { // it goes into the path
		return domain.Ticket{}, httpcall.Unexpected
	}
	if _, err := b.caller.JSON(ctx, "update", http.MethodPut, "/api/v2/tickets/"+target.SysID, nil,
		domain.Object{}.Set("ticket", body), false); err != nil {
		return domain.Ticket{}, err
	}
	if change.State != nil && *change.State != "" {
		target.State = *change.State
	}
	return target, nil
}

// ReadBack reads the ticket afresh, and looks for marker in its newest comments.
func (b *Backend) ReadBack(ctx context.Context, target domain.Ticket, marker string) (*domain.AfterWrite, error) {
	current, err := b.GetTicket(ctx, target.Number)
	if err != nil || current == nil {
		return nil, err
	}
	if !ticketID.MatchString(current.SysID) { // it goes into the path
		return nil, httpcall.Unexpected
	}
	page, err := b.get(ctx, "comments", "/api/v2/tickets/"+current.SysID+"/comments",
		url.Values{"sort_order": {"desc"}, "per_page": {strconv.Itoa(pageSize)}}, false)
	if err != nil {
		return nil, err
	}
	var r httpcall.Reader
	after := &domain.AfterWrite{Ticket: *current}
	for _, row := range r.List(r.Item(page, "comments")) {
		if !strings.Contains(r.TextOf(row, "html_body"), marker) && !strings.Contains(r.TextOf(row, "body"), marker) {
			continue
		}
		// Only false is private: a comment that does not say is taken for public.
		if flag, isFlag := r.Item(row, "public").(bool); isFlag && !flag {
			after.NoteFound = true
		} else {
			after.Exposed = true
		}
	}
	if r.Err() != nil {
		return nil, r.Err()
	}
	return after, nil
}
