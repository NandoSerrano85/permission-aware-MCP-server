// Package jira is the Jira Service Management Cloud backend, over its REST APIs.
//
// A ticket is a request, its number is the issue key, and its assignment group is its
// project key. Issues are read with the platform API (v2, whose text fields are plain
// strings) and searched with /search/jql. A work note is written with the service desk
// API's comment endpoint and "public": false, the documented way to keep it from the
// customer, and it is read back from the internal comments only.
//
// Unlike the other systems, a change that sets a state is two requests: the note, then the
// transition. The note goes first, so a change that stops halfway is on the ticket and the
// re-read says which half is missing.
//
// It is built from Atlassian's REST reference and tested against a stand-in transport, not
// a live site, and sends what the Python server's adapter sends: recorded/vectors.json holds
// the requests of both.
//
// Credentials are passed in by the caller, which reads them from the environment. They are
// in no log line, no error and nothing a value of this package prints as.
package jira

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

const (
	summaryFields = "summary,status,priority,project,updated"
	ticketFields  = summaryFields + ",description"
	pageSize      = 100
	// How much of a transition's or a field's name an error repeats.
	nameLength = 80
	// How far a search can be paged.
	maxSearchResults = 1000
	maxCommentPages  = 50
	// Where a token with scopes is accepted.
	gateway = "https://api.atlassian.com/ex/jira/"
	// System is what the ticketing system is called in a message.
	System = "Jira"
)

var (
	issueKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,9}-[1-9][0-9]{0,9}$`)
	// ProjectKey is what an assignment group must look like: a project's key.
	ProjectKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,9}$`)
	cloudID    = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	// An issue's id as Jira makes one. It goes into a path.
	issueID = regexp.MustCompile(`^[0-9A-Za-z_-]+$`)
)

var badTransitions = ports.BackendError("JIRA_TRANSITIONS must be Status=Transition pairs separated by ';', " +
	"each status once")

// ParseTransitions reads JIRA_TRANSITIONS: Status=Transition name pairs, separated by ";".
// The statuses are case-folded.
func ParseTransitions(text string) (map[string]string, error) {
	chosen := map[string]string{}
	for _, part := range strings.Split(text, ";") {
		pair := domain.Strip(part)
		if pair == "" {
			continue
		}
		before, after, _ := strings.Cut(pair, "=")
		status, name := domain.Fold(domain.Strip(before)), domain.Strip(after)
		if _, twice := chosen[status]; status == "" || name == "" || twice {
			return nil, badTransitions
		}
		chosen[status] = name
	}
	return chosen, nil
}

// Options are the settings that are not always given, and what tests replace. The zero
// value is a site reached by its own address, the network and the machine's clock.
type Options struct {
	// CloudID is for a token with scopes: the site's cloud id, used in place of its address.
	CloudID string
	// Transitions says which transition to take where several lead to one status, by the
	// status's case-folded name: see ParseTransitions.
	Transitions map[string]string
	Transport   http.RoundTripper
	Clock       func() float64 // seconds since 1970
}

// Backend reads requests and knowledge articles, and applies one approved change.
type Backend struct {
	caller      *httpcall.Caller
	transitions map[string]string
}

var _ ports.TicketBackend = (*Backend)(nil)

// New connects as one account. Any address that is not Atlassian's is refused: the
// account's token goes to no other host.
func New(siteURL, email, token string, options Options) (*Backend, error) {
	var base string
	switch {
	case options.CloudID == "":
		var err error
		base, err = httpcall.SiteBase(siteURL, []string{".atlassian.net"},
			"JIRA_SITE_URL must be an https atlassian.net address")
		if err != nil {
			return nil, err
		}
	case cloudID.MatchString(options.CloudID):
		base = gateway + options.CloudID
	default:
		return nil, ports.BackendError("JIRA_CLOUD_ID must be the site's cloud id")
	}
	if email == "" || token == "" {
		return nil, ports.BackendError("JIRA_EMAIL and JIRA_API_TOKEN must both be set")
	}
	clock := options.Clock
	if clock == nil {
		clock = func() float64 { return float64(time.Now().UnixMicro()) / 1e6 }
	}
	return &Backend{
		caller: &httpcall.Caller{
			System: System, Base: base, Client: httpcall.NewClient(options.Transport), Sign: httpcall.Basic(email, token), Clock: clock,
		},
		transitions: options.Transitions,
	}, nil
}

// String hides everything, so that a Backend printed by mistake shows nothing.
func (b *Backend) String() string { return "JiraBackend(<address and credentials hidden>)" }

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

// Fit is what Jira understands of what a scope file can name, before the site is asked:
// each site defines its own statuses and priorities, and a group is a project key.
func (b *Backend) Fit() domain.Fit { return domain.Fit{GroupFormat: ProjectKey} }

// TicketNumber is an issue key, in capitals.
func (b *Backend) TicketNumber(text string) (string, error) {
	key := domain.Upper(domain.Strip(text))
	if !issueKey.MatchString(key) {
		return "", domain.InvalidInput("ticket number must be an issue key, such as ITS-123")
	}
	return key, nil
}

// CheckNote refuses a note that could end the block it is stored in: only the block's own
// tag can close it.
func (b *Backend) CheckNote(note string) error {
	if strings.Contains(domain.Lower(note), "{noformat") {
		return domain.InvalidInput("work note may not contain {noformat in this ticketing system")
	}
	return nil
}

// get reads from path. operation names the call in a trace, which never holds the path.
func (b *Backend) get(ctx context.Context, operation, path string, query url.Values, missingIsNil bool) (any, error) {
	return b.caller.JSON(ctx, operation, http.MethodGet, path, query, nil, missingIsNil)
}

func ticket(issue any) (domain.Ticket, error) {
	var r httpcall.Reader
	fields := r.Item(issue, "fields")
	read := domain.Ticket{
		Number: r.StrOf(issue, "key"), SysID: r.StrOf(issue, "id"),
		ShortDescription: r.TextOf(fields, "summary"), Description: r.TextOf(fields, "description"),
		State:           r.StrOf(r.Item(fields, "status"), "name"),
		AssignmentGroup: r.StrOf(r.Item(fields, "project"), "key"),
		Version:         r.StrOf(fields, "updated"),
	}
	if priority := r.Get(fields, "priority"); httpcall.Truthy(priority) {
		read.Priority = r.TextOf(priority, "name")
	}
	if r.Err() != nil {
		return domain.Ticket{}, r.Err()
	}
	return read, nil
}

// SearchTickets asks for issues of the caller's projects only.
func (b *Backend) SearchTickets(ctx context.Context, text string, limit int, groups []string, offset int) ([]domain.Ticket, error) {
	// Only project keys reach the query. With none left there is nothing to search:
	// leaving the clause out would search every project.
	var projects []string
	for _, group := range groups {
		if ProjectKey.MatchString(group) {
			projects = append(projects, `"`+group+`"`)
		}
	}
	words := domain.SearchWords(text)
	if len(projects) == 0 || words == "" || offset >= maxSearchResults {
		return []domain.Ticket{}, nil
	}
	jql := "project in (" + strings.Join(projects, ", ") + `) AND summary ~ "` + words +
		`" ORDER BY updated DESC, key DESC`
	// This search pages by token, not by offset, so reach the offset by reading up to it.
	wanted := min(offset+limit, maxSearchResults)
	var found []any
	token, complete := "", false
	for range 2 * maxSearchResults / pageSize {
		query := url.Values{
			"jql": {jql}, "fields": {summaryFields}, "maxResults": {strconv.Itoa(min(pageSize, wanted-len(found)))},
		}
		if token != "" {
			query.Set("nextPageToken", token)
		}
		page, err := b.get(ctx, "search", "/rest/api/2/search/jql", query, false)
		if err != nil {
			return nil, err
		}
		var r httpcall.Reader
		issues := r.List(r.Item(page, "issues"))
		found = append(found, issues...)
		token = ""
		if next := r.Get(page, "nextPageToken"); !httpcall.Truthy(r.Get(page, "isLast")) && httpcall.Truthy(next) {
			if _, isFlag := next.(bool); isFlag {
				return nil, httpcall.Unexpected
			}
			token = r.Str(next)
		}
		if r.Err() != nil {
			return nil, r.Err()
		}
		if len(found) >= wanted || token == "" || len(issues) == 0 {
			complete = true
			break
		}
	}
	if !complete {
		// A shorter list would read as the end of the results.
		return nil, ports.BackendError("the ticket search came back in too many short pages")
	}
	tickets := []domain.Ticket{}
	for _, issue := range found[min(offset, len(found)):min(wanted, len(found))] {
		read, err := ticket(issue)
		if err != nil {
			return nil, err
		}
		tickets = append(tickets, read)
	}
	return tickets, nil
}

// GetTicket returns nil for an issue that does not exist, or that the account cannot see.
func (b *Backend) GetTicket(ctx context.Context, number string) (*domain.Ticket, error) {
	if !issueKey.MatchString(number) { // it goes into the path
		return nil, httpcall.Unexpected
	}
	issue, err := b.get(ctx, "issue", "/rest/api/2/issue/"+number, url.Values{"fields": {ticketFields}}, true)
	if err != nil || issue == nil {
		return nil, err
	}
	read, err := ticket(issue)
	if err != nil {
		return nil, err
	}
	return &read, nil
}

// DescribeSite says what the site has of what a scope file names, for the check at start.
// priorities says whether to ask for them.
func (b *Backend) DescribeSite(groups []string, priorities bool) (domain.Site, error) {
	ctx := context.Background() // no user's call: the server is starting
	site := domain.Site{BadGroups: map[string]string{}}
	keys := slices.Clone(groups)
	slices.Sort(keys)
	for _, key := range slices.Compact(keys) {
		if !ProjectKey.MatchString(key) {
			continue
		}
		project, err := b.get(ctx, "project", "/rest/api/2/project/"+key, nil, true)
		if err != nil {
			return domain.Site{}, err
		}
		if project == nil {
			site.BadGroups[key] = "is not a project, or the account cannot see it"
			continue
		}
		var r httpcall.Reader
		now, kind := r.StrOf(project, "key"), r.StrOf(project, "projectTypeKey")
		if r.Err() != nil {
			return domain.Site{}, r.Err()
		}
		switch {
		case now != key:
			site.BadGroups[key] = "is now the project " + domain.Visible(now)
		case kind != "service_desk":
			site.BadGroups[key] = "is not a service desk project"
		default:
			listed, err := b.get(ctx, "statuses", "/rest/api/2/project/"+key+"/statuses", nil, false)
			if err != nil {
				return domain.Site{}, err
			}
			if site.States == nil {
				site.States = domain.Names{}
			}
			for _, issueType := range r.List(listed) {
				for _, status := range r.List(r.Item(issueType, "statuses")) {
					site.States[domain.Fold(r.StrOf(status, "name"))] = struct{}{}
				}
			}
			if r.Err() != nil {
				return domain.Site{}, r.Err()
			}
		}
	}
	if priorities {
		// Deprecated, with no date given for its removal. Its replacement is paged:
		// /rest/api/2/priority/search. This is the one the Python server asks.
		rows, err := b.get(ctx, "priorities", "/rest/api/2/priority", nil, false)
		if err != nil {
			return domain.Site{}, err
		}
		var r httpcall.Reader
		site.Priorities = domain.Names{}
		for _, row := range r.List(rows) {
			site.Priorities[domain.Fold(r.StrOf(row, "name"))] = struct{}{}
		}
		if r.Err() != nil {
			return domain.Site{}, r.Err()
		}
	}
	return site, nil
}

// SearchKnowledge gives each article's excerpt: the search does not give its whole text.
func (b *Backend) SearchKnowledge(ctx context.Context, text string, limit int) ([]domain.Article, error) {
	words := domain.SearchWords(text)
	if words == "" {
		return []domain.Article{}, nil
	}
	page, err := b.get(ctx, "knowledge", "/rest/servicedeskapi/knowledgebase/article", url.Values{
		"query": {words}, "highlight": {"false"}, "limit": {strconv.Itoa(limit)},
	}, false)
	if err != nil {
		return nil, err
	}
	var r httpcall.Reader
	rows := r.List(r.Item(page, "values"))
	articles := []domain.Article{}
	for _, row := range rows[:min(limit, len(rows))] {
		article := domain.Article{Title: r.TextOf(row, "title"), Text: r.TextOf(row, "excerpt")}
		if source := r.Get(row, "source"); httpcall.Truthy(source) {
			article.Number = r.TextOf(source, "pageId")
		}
		articles = append(articles, article)
	}
	if r.Err() != nil {
		return nil, r.Err()
	}
	return articles, nil
}

func shown(name string) string { return domain.Truncate(domain.Visible(name), nameLength) }

type transition struct {
	id, name string
	required []string // the fields it needs and this server does not fill
}

// required is the names of the fields a transition needs that have no default.
func required(r *httpcall.Reader, row any) []string {
	fields := r.Get(row, "fields")
	if !httpcall.Truthy(fields) {
		return nil
	}
	object, isObject := fields.(domain.Object)
	if !isObject {
		r.Fail()
		return nil
	}
	var names []string
	for _, field := range object {
		if httpcall.Truthy(r.Get(field.Value, "required")) && !httpcall.Truthy(r.Get(field.Value, "hasDefaultValue")) {
			name := field.Key
			if given := r.Get(field.Value, "name"); httpcall.Truthy(given) {
				name = r.Str(given)
			}
			names = append(names, name)
		}
	}
	return names
}

// transitionTo is the transition that takes this ticket to state, if there is no choice to
// make and nothing to fill in.
func (b *Backend) transitionTo(ctx context.Context, target domain.Ticket, state string) (string, error) {
	if !issueID.MatchString(target.SysID) { // it goes into the path
		return "", httpcall.Unexpected
	}
	listed, err := b.get(ctx, "transitions", "/rest/api/2/issue/"+target.SysID+"/transitions",
		url.Values{"expand": {"transitions.fields"}}, false)
	if err != nil {
		return "", err
	}
	var r httpcall.Reader
	var matches []transition
	for _, row := range r.List(r.Item(listed, "transitions")) {
		if domain.Fold(r.StrOf(r.Item(row, "to"), "name")) != domain.Fold(state) {
			continue
		}
		if object, _ := row.(domain.Object); object != nil {
			if available, said := object.Get("isAvailable"); said && !httpcall.Truthy(available) {
				continue
			}
		}
		matches = append(matches, transition{r.StrOf(row, "id"), r.TextOf(row, "name"), required(&r, row)})
	}
	if r.Err() != nil {
		return "", r.Err()
	}
	if chosen, named := b.transitions[domain.Fold(state)]; named {
		matches = slices.DeleteFunc(matches, func(m transition) bool { return domain.Fold(m.name) != domain.Fold(chosen) })
	}
	to := "to '" + domain.Visible(state) + "'"
	if len(matches) == 0 {
		return "", ports.ChangeRefused("this ticket has no transition " + to + " now")
	}
	sortedShown := func(names []string) string {
		all := make([]string, len(names))
		for i, name := range names {
			all[i] = shown(name)
		}
		slices.Sort(all)
		return strings.Join(all, ", ")
	}
	// The approver sees only the status, so which transition runs must not be a choice
	// made here: one needing fields counts too.
	if len(matches) > 1 {
		names := make([]string, len(matches))
		for i, match := range matches {
			names[i] = match.name
		}
		return "", ports.ChangeRefused("several transitions lead " + to + " (" + sortedShown(names) +
			"); whoever runs this server must name one in JIRA_TRANSITIONS")
	}
	if len(matches[0].required) > 0 {
		return "", ports.ChangeRefused("the transition " + to + " needs fields this server does not fill: " +
			sortedShown(matches[0].required) + ". Make this change in Jira.")
	}
	return matches[0].id, nil
}

// moves reports whether a change sets a state the ticket is not in.
func moves(target domain.Ticket, change domain.Change) bool {
	return change.State != nil && domain.Fold(*change.State) != domain.Fold(target.State)
}

// CheckChange asks Jira whether this ticket can be taken to the change's state.
func (b *Backend) CheckChange(ctx context.Context, target domain.Ticket, change domain.Change) error {
	if !moves(target, change) {
		return nil
	}
	_, err := b.transitionTo(ctx, target, *change.State)
	return err
}

// UpdateTicket writes the note, then makes the transition.
func (b *Backend) UpdateTicket(ctx context.Context, target domain.Ticket, change domain.Change) (domain.Ticket, error) {
	transition := ""
	if moves(target, change) {
		// Looked up before anything is written, so an impossible state writes nothing.
		var err error
		if transition, err = b.transitionTo(ctx, target, *change.State); err != nil {
			return domain.Ticket{}, err
		}
	}
	if change.WorkNote != nil {
		if err := b.CheckNote(*change.WorkNote); err != nil {
			return domain.Ticket{}, err
		}
		if !issueKey.MatchString(target.Number) { // it goes into the path
			return domain.Ticket{}, httpcall.Unexpected
		}
		body := domain.Object{}.Set("body", "{noformat}\n"+*change.WorkNote+"\n{noformat}").Set("public", false)
		if _, err := b.caller.JSON(ctx, "comment", http.MethodPost, "/rest/servicedeskapi/request/"+target.Number+"/comment",
			nil, body, false); err != nil {
			return domain.Ticket{}, err
		}
	}
	if transition != "" {
		body := domain.Object{}.Set("transition", domain.Object{}.Set("id", transition))
		_, err := b.caller.JSON(ctx, "transition", http.MethodPost, "/rest/api/2/issue/"+target.SysID+"/transitions", nil, body, false)
		var limited *ports.RateLimitedError
		if errors.As(err, &limited) && change.WorkNote != nil {
			// A 429 usually means nothing was written. The note already was.
			return domain.Ticket{}, &ports.HalfWrittenError{
				Message: "the work note was added, but the ticketing system is rate limiting requests and the " +
					"state was not changed",
				RetryAfter: limited.RetryAfter,
			}
		}
		if err != nil {
			return domain.Ticket{}, err
		}
	}
	if change.State != nil && *change.State != "" {
		target.State = *change.State
	}
	return target, nil
}

// findComment says whether an internal comment holds marker, and whether a public one does.
func (b *Backend) findComment(ctx context.Context, number, marker string) (internal, public bool, err error) {
	if !issueKey.MatchString(number) { // it goes into the path
		return false, false, httpcall.Unexpected
	}
	start := 0
	for range maxCommentPages {
		// An issue that is not a service desk request has no such comments.
		page, err := b.get(ctx, "comments", "/rest/servicedeskapi/request/"+number+"/comment",
			url.Values{"start": {strconv.Itoa(start)}, "limit": {strconv.Itoa(pageSize)}}, true)
		if err != nil {
			return false, false, err
		}
		if page == nil {
			break
		}
		var r httpcall.Reader
		rows := r.List(r.Item(page, "values"))
		for _, comment := range rows {
			if !strings.Contains(r.TextOf(comment, "body"), marker) || r.Err() != nil {
				continue
			}
			// Only false is internal: a comment that does not say is taken for public.
			if flag, isFlag := r.Item(comment, "public").(bool); isFlag && !flag {
				internal = true
			} else {
				public = true
			}
		}
		last := httpcall.Truthy(r.Item(page, "isLastPage"))
		if r.Err() != nil {
			return false, false, r.Err()
		}
		if last || len(rows) == 0 {
			break
		}
		start += len(rows)
	}
	return internal, public, nil
}

// ReadBack reads the issue afresh, and looks for marker in its comments.
func (b *Backend) ReadBack(ctx context.Context, target domain.Ticket, marker string) (*domain.AfterWrite, error) {
	current, err := b.GetTicket(ctx, target.Number)
	if err != nil || current == nil {
		return nil, err
	}
	internal, public, err := b.findComment(ctx, current.Number, marker)
	if err != nil {
		return nil, err
	}
	return &domain.AfterWrite{Ticket: *current, NoteFound: internal, Exposed: public}, nil
}
