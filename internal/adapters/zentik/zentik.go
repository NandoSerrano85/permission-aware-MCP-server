// Package zentik calls the Zentik tracker's API.
//
// The server has one identity at the tracker, a secret of its own, and names the agent it
// acts for on each request. A person's sign-in token is passed on only where the tracker
// asks for one, and is never kept, logged or put into an error.
package zentik

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
)

const (
	agentHeader    = "Zentik-Agent"
	approverHeader = "Zentik-Approver"
	// MinSecret is the shortest secret the tracker accepts.
	MinSecret = 32
	// The longest answer read. An issue with its history fits many times over.
	maxAnswer = 4 << 20
	timeout   = 20 * time.Second
)

// Client is a ports.Tracker over HTTP.
type Client struct {
	base   string
	secret string
	http   *http.Client
}

var _ ports.Tracker = (*Client)(nil)

// New makes a Client. The address must be https, or http on this machine: the secret
// and people's tokens travel to it.
func New(address, secret string) (*Client, error) {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("the tracker's address must be a URL such as https://tracker.example.com")
	}
	host := parsed.Hostname()
	local := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if parsed.Scheme != "https" && !(parsed.Scheme == "http" && local) {
		return nil, errors.New("the tracker's address must be https, or http on this machine")
	}
	if len(secret) < MinSecret {
		return nil, fmt.Errorf("the tracker's secret must be at least %d characters", MinSecret)
	}
	return &Client{
		base: strings.TrimSuffix(parsed.Scheme+"://"+parsed.Host+parsed.Path, "/"), secret: secret,
		http: &http.Client{
			Timeout: timeout,
			// A redirect would carry the secret to wherever it points.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// send makes one request. Exactly one of agent and person is set: who it is made for.
func (c *Client) send(method, path string, query url.Values, agent, person, approver string, body, into any) error {
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	request, err := http.NewRequest(method, target, reader)
	if err != nil {
		return ports.BackendError("the tracker's address cannot be asked")
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if person != "" {
		request.Header.Set("Authorization", "Bearer "+person)
	} else {
		request.Header.Set("Authorization", "Bearer "+c.secret)
		request.Header.Set(agentHeader, agent)
	}
	if approver != "" {
		request.Header.Set(approverHeader, "Bearer "+approver)
	}
	response, err := c.http.Do(request)
	if err != nil {
		// The error's text holds the address and nothing of the headers.
		var timedOut interface{ Timeout() bool }
		if errors.As(err, &timedOut) && timedOut.Timeout() {
			return ports.BackendError("the tracker did not answer in time")
		}
		return ports.BackendError("the tracker cannot be reached")
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer+1))
	if err != nil || len(data) > maxAnswer {
		return ports.BackendError("the tracker's answer could not be read")
	}
	switch {
	case response.StatusCode == http.StatusTooManyRequests:
		wait, _ := strconv.ParseFloat(response.Header.Get("Retry-After"), 64)
		return &ports.RateLimitedError{RetryAfter: wait}
	case response.StatusCode >= 200 && response.StatusCode < 300:
		if json.Unmarshal(data, into) != nil {
			return ports.BackendError("the tracker's answer could not be read")
		}
		return nil
	case response.StatusCode == http.StatusUnauthorized && person == "":
		return ports.BackendError("the tracker refused this server's secret")
	case response.StatusCode >= 500:
		return ports.BackendError(fmt.Sprintf("the tracker answered HTTP %d", response.StatusCode))
	}
	var refused struct {
		Error struct {
			Code, Field, Message, Issue string
			ApprovedBy                  string `json:"approved_by"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &refused) != nil || refused.Error.Code == "" {
		return ports.BackendError(fmt.Sprintf("the tracker answered HTTP %d", response.StatusCode))
	}
	out := &ports.TrackerRefusal{Code: refused.Error.Code, Field: refused.Error.Field, Message: refused.Error.Message}
	// What an already applied proposal wrote. Kept only in the shapes they must have.
	if key, err := domain.IssueKey(refused.Error.Issue); err == nil {
		out.Issue = key
	}
	out.ApprovedBy = domain.Truncate(domain.CleanText(refused.Error.ApprovedBy), 200)
	return out
}

func (c *Client) forAgent(method, path string, query url.Values, agent string, body, into any) error {
	return c.send(method, "/v1/agent"+path, query, agent, "", "", body, into)
}

// issuePath is the path of an issue. The key was validated; escaping it costs nothing.
func issuePath(key, rest string) string { return "/issues/" + url.PathEscape(key) + rest }

func (c *Client) Team(agent string) (team ports.Team, err error) {
	if err = c.forAgent(http.MethodGet, "/me", nil, agent, nil, &team); err == nil {
		err = current(team)
	}
	return team, err
}

// current refuses to go on with a tracker that does not say who can open what. Every rule
// about projects here rests on its word, and guessing would blame the agent or the person.
func current(team ports.Team) error {
	if team.Missing() {
		return ports.OldTracker
	}
	return nil
}

type rows struct {
	Issues []ports.IssueRow `json:"issues"`
}

func (c *Client) Ready(agent, project string, limit int) ([]ports.IssueRow, error) {
	query := url.Values{"limit": {strconv.Itoa(limit)}}
	if project != "" {
		query.Set("project", project)
	}
	var out rows
	return out.Issues, c.forAgent(http.MethodGet, "/ready", query, agent, nil, &out)
}

func (c *Client) Search(agent, text string, limit int) ([]ports.IssueRow, error) {
	var out rows
	query := url.Values{"q": {text}, "limit": {strconv.Itoa(limit)}}
	return out.Issues, c.forAgent(http.MethodGet, "/issues", query, agent, nil, &out)
}

func (c *Client) Issue(agent, key string) (issue ports.Issue, err error) {
	return issue, c.forAgent(http.MethodGet, issuePath(key, ""), nil, agent, nil, &issue)
}

func (c *Client) Claim(agent, key string) (issue ports.Issue, err error) {
	return issue, c.forAgent(http.MethodPut, issuePath(key, "/claim"), nil, agent, nil, &issue)
}

func (c *Client) Release(agent, key string) (issue ports.Issue, err error) {
	return issue, c.forAgent(http.MethodDelete, issuePath(key, "/claim"), nil, agent, nil, &issue)
}

func (c *Client) Comment(agent, key, text string) (issue ports.Issue, err error) {
	return issue, c.forAgent(http.MethodPost, issuePath(key, "/comments"), nil, agent, map[string]string{"text": text}, &issue)
}

func (c *Client) Submit(agent, key, pullRequest string) (issue ports.Issue, err error) {
	return issue, c.forAgent(http.MethodPost, issuePath(key, "/review"), nil, agent,
		map[string]string{"pull_request": pullRequest}, &issue)
}

func (c *Client) Ask(agent, key, question string) (issue ports.Issue, err error) {
	return issue, c.forAgent(http.MethodPost, issuePath(key, "/question"), nil, agent,
		map[string]string{"question": question}, &issue)
}

func (c *Client) Apply(agent, approver string, change ports.Approved) (issue ports.Issue, err error) {
	if approver == "" {
		return issue, &ports.TrackerRefusal{Code: "forbidden", Message: "A change like this needs a person's approval."}
	}
	return issue, c.send(http.MethodPost, "/v1/agent/changes", nil, agent, "", approver, wire(change), &issue)
}

// IssueFor reads one issue as a person, with their own token and not the server's secret.
func (c *Client) IssueFor(token, workspace, key string) (issue ports.Issue, err error) {
	if token == "" {
		return issue, &ports.TrackerRefusal{Code: "unauthenticated", Message: "Sign in first."}
	}
	return issue, c.send(http.MethodGet, "/v1/workspaces/"+url.PathEscape(workspace)+issuePath(key, ""), nil, "", token, "", nil, &issue)
}

// Look asks as a person whether a proposal was written.
func (c *Client) Look(token, workspace, proposalID string) (found ports.Written, err error) {
	if token == "" {
		return found, &ports.TrackerRefusal{Code: "unauthenticated", Message: "Sign in first."}
	}
	var out struct {
		Written    *bool  `json:"written"`
		Issue      string `json:"issue"`
		ApprovedBy string `json:"approved_by"`
	}
	path := "/v1/workspaces/" + url.PathEscape(workspace) + "/proposals/" + url.PathEscape(proposalID)
	if err = c.send(http.MethodGet, path, nil, "", token, "", nil, &out); err != nil {
		return found, err
	}
	// "Not written" is acted on, so it has to have been said.
	if out.Written == nil {
		return found, ports.BackendError("the tracker did not say whether the change was written")
	}
	found = ports.Written{Written: *out.Written, ApprovedBy: domain.Truncate(domain.CleanText(out.ApprovedBy), 200)}
	if key, bad := domain.IssueKey(out.Issue); bad == nil {
		found.Issue = key
	}
	return found, nil
}

func (c *Client) Person(token, workspace string) (team ports.Team, err error) {
	if token == "" {
		return team, &ports.TrackerRefusal{Code: "unauthenticated", Message: "Sign in first."}
	}
	if err = c.send(http.MethodGet, "/v1/workspaces/"+url.PathEscape(workspace), nil, "", token, "", nil, &team); err == nil {
		err = current(team)
	}
	return team, err
}

// wire is a change as the tracker reads it: no priority and nobody assigned are null
// there, and "" here.
func wire(change ports.Approved) map[string]any {
	fields := func(f any) map[string]any {
		data, _ := json.Marshal(f)
		var out map[string]any
		_ = json.Unmarshal(data, &out)
		for _, key := range []string{"priority", "assignee_id"} {
			if value, set := out[key]; set && value == "" {
				out[key] = nil
			}
		}
		return out
	}
	out := map[string]any{"proposal_id": change.ProposalID, "kind": change.Kind,
		"set": fields(change.Set), "expect": fields(change.Expect)}
	for key, value := range map[string]string{"project": change.Project, "issue": change.Issue, "blocker": change.Blocker} {
		if value != "" {
			out[key] = value
		}
	}
	return out
}
