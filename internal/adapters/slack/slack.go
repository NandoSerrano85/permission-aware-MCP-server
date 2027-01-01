// Package slack posts each change that awaits approval to the operators' channel, with a
// button they approve it by, and tells a request that Slack signed from one it did not.
//
// The message shows the same screen the terminal and the approval page show. The agent
// wrote some of that text, so it goes into plain_text objects only, which Slack does not
// parse for mentions, links or formatting: a note cannot ping a channel or dress up a link.
//
// The bot token and the signing secret come from the environment and are never logged.
package slack

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/telemetry"
)

const (
	// ApproveAction is the id of the button an operator approves a change by.
	ApproveAction = "ticketmcp_approve"
	// MaxSkew is how many seconds a signed request's timestamp may be from now.
	MaxSkew = 300

	apiURL       = "https://slack.com/api/chat.postMessage"
	responseHost = "hooks.slack.com"
	// Slack allows 3000 characters in one text object and 50 blocks in one message.
	chunk            = 2900
	mostScreenBlocks = 40
	// Each call to Slack may take this long, and its answer be this long. An answer to a
	// posted message repeats the message.
	within        = 10 * time.Second
	longestAnswer = 1 << 20
)

// Error means that Slack refused or could not be reached. The message never holds a
// credential, and never the address that was called.
type Error string

func (e Error) Error() string { return string(e) }

// Settings are where to post and how to check that a button press came from Slack.
type Settings struct {
	BotToken      string `json:"-"`
	SigningSecret string `json:"-"`
	Channel       string
	TeamID        string
}

// String is the settings without the two credentials, however they are printed.
func (s Settings) String() string {
	return "Slack approvals in channel " + s.Channel + " of workspace " + s.TeamID
}

// Format is String for every verb: %#v and %d print no credential either.
func (s Settings) Format(to fmt.State, _ rune) { _, _ = io.WriteString(to, s.String()) }

// LogValue is what a log line holds of the settings.
func (s Settings) LogValue() slog.Value {
	return slog.GroupValue(slog.String("channel", s.Channel), slog.String("team", s.TeamID))
}

// SignatureIsValid checks Slack's v0 request signature: HMAC-SHA256 over
// "v0:{timestamp}:{body}" under the app's signing secret, with a timestamp no more than
// MaxSkew seconds from now. The timestamp is digits and nothing else.
func SignatureIsValid(secret, timestamp string, body []byte, signature string, now float64) bool {
	if secret == "" || timestamp == "" || len(timestamp) > 18 {
		return false
	}
	for i := 0; i < len(timestamp); i++ {
		if timestamp[i] < '0' || timestamp[i] > '9' {
			return false
		}
	}
	sentAt, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || math.Abs(now-float64(sentAt)) > MaxSkew {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + timestamp + ":"))
	mac.Write(body)
	expected := "v0=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(signature))
}

// --- the channel message -----------------------------------------------------------------

func plain(text string) domain.Object {
	return domain.Object{{Key: "type", Value: "plain_text"}, {Key: "text", Value: text}, {Key: "emoji", Value: false}}
}

func section(text string) domain.Object {
	return domain.Object{{Key: "type", Value: "section"}, {Key: "text", Value: plain(text)}}
}

func contextBlock(text string) domain.Object {
	return domain.Object{{Key: "type", Value: "context"}, {Key: "elements", Value: []any{plain(text)}}}
}

// For the one field Slack reads as mrkdwn: its three control characters.
var escape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// ScreenChunks is the screen in pieces of at most 2900 characters, split between lines.
func ScreenChunks(screen string) []string {
	var chunks []string
	current := ""
	for _, line := range strings.Split(screen, "\n") {
		for domain.Length(line) > chunk { // a single very long line
			if current != "" {
				chunks = append(chunks, current)
				current = ""
			}
			head := domain.Truncate(line, chunk)
			chunks = append(chunks, head)
			line = line[len(head):]
		}
		candidate := line
		if current != "" {
			candidate = current + "\n" + line
		}
		if domain.Length(candidate) > chunk {
			chunks = append(chunks, current)
			current = line
		} else {
			current = candidate
		}
	}
	if current != "" {
		chunks = append(chunks, current)
	}
	return chunks
}

func standing(p domain.PendingChange, approvers []string) string {
	shown := make([]string, len(approvers))
	for i, approver := range approvers {
		shown[i] = domain.Visible(approver)
	}
	soFar := strings.Join(shown, ", ")
	if soFar == "" {
		soFar = "nobody yet"
	}
	if p.Risk == domain.High || p.ApprovalsNeeded > 1 {
		return fmt.Sprintf("Risk: %s. Needs %d different operators, not %s. Approved so far: %s.",
			domain.Visible(p.Risk), p.ApprovalsNeeded, domain.Visible(p.User), soFar)
	}
	return fmt.Sprintf("Risk: %s. Needs one operator. Approved so far: %s.", domain.Visible(p.Risk), soFar)
}

// ChangeMessage is the channel message for a pending change: its screen, where its
// approval stands, and the Approve button while it can still be approved. done, when not
// empty, replaces the button with a closing line once it cannot.
func ChangeMessage(p domain.PendingChange, approvers []string, done string) domain.Object {
	chunks := ScreenChunks(service.Describe(p, approvers))
	fallback := escape.Replace(fmt.Sprintf("Change %s on %s for %s awaits approval",
		p.ChangeID, domain.Visible(p.TicketNumber), domain.Visible(p.User)))
	blocks := []any{
		domain.Object{{Key: "type", Value: "header"}, {Key: "text", Value: plain("Ticket change awaiting approval")}},
		section(standing(p, approvers)),
	}
	message := func() domain.Object {
		return domain.Object{{Key: "text", Value: fallback}, {Key: "blocks", Value: blocks}}
	}
	if len(chunks) > mostScreenBlocks {
		blocks = append(blocks, section("This change is too long to show in Slack. Approve it in the terminal "+
			"with ticket-mcp approve "+p.ChangeID+", or on the approval page."))
		return message()
	}
	for _, piece := range chunks {
		blocks = append(blocks, section(piece))
	}
	if done != "" {
		blocks = append(blocks, contextBlock(done))
		return message()
	}
	button := domain.Object{
		{Key: "type", Value: "button"},
		{Key: "action_id", Value: ApproveAction},
		{Key: "text", Value: plain("Approve exactly this change")},
		{Key: "style", Value: "primary"},
		{Key: "value", Value: p.ChangeID + ":" + p.Fingerprint},
		{Key: "confirm", Value: domain.Object{
			{Key: "title", Value: plain("Approve this change?")},
			{Key: "text", Value: plain("You approve exactly the change shown in this message. If it " +
				"has changed since, nothing is approved.")},
			{Key: "confirm", Value: plain("Approve")},
			{Key: "deny", Value: plain("Cancel")},
		}},
	}
	blocks = append(blocks,
		domain.Object{{Key: "type", Value: "actions"}, {Key: "elements", Value: []any{button}}},
		contextBlock("The one-time token goes only to the operator whose approval completes "+
			"the change, in a message only they can see."))
	return message()
}

// --- the two calls the server makes to Slack ---------------------------------------------

// Client makes the two calls the server makes to Slack.
type Client struct {
	token string
	http  *http.Client
}

// NewClient makes a client. transport is for tests; nil is the network. No redirect is
// followed: the bot token goes to Slack's own host and no other.
func NewClient(botToken string, transport http.RoundTripper) *Client {
	client := httpcall.NewClient(transport)
	client.Timeout = within
	return &Client{token: botToken, http: client}
}

// send posts JSON and reads the answer. reaching says what was being done, for the error.
func (c *Client) send(address string, body domain.Object, token, reaching string) (int, []byte, error) {
	request, err := http.NewRequest(http.MethodPost, address, bytes.NewReader([]byte(domain.Result.Encode(body))))
	if err != nil {
		return 0, nil, Error(reaching + ": InvalidURL")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "ticket-mcp")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := c.http.Do(request)
	if err != nil { // whose text may hold the address
		return 0, nil, Error(reaching + ": " + httpcall.Kind(err))
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(response.Body, longestAnswer+1))
	if err != nil {
		return 0, nil, Error(reaching + ": " + httpcall.Kind(err))
	}
	return response.StatusCode, answer, nil
}

const (
	statusCode = "http.response.status_code"
	spanError  = "SlackError" // how a call that could not be made is marked in a trace
)

// begin begins the span of a call to Slack, which names the call and not its address.
func begin(ctx context.Context, name string) telemetry.Span {
	_, span := telemetry.Start(ctx, name, telemetry.Client, telemetry.Text("http.request.method", http.MethodPost))
	return span
}

// Post posts a message to a channel. Its error is an Error.
func (c *Client) Post(ctx context.Context, channel string, message domain.Object) error {
	span := begin(ctx, "Slack chat.postMessage")
	defer span.Done(nil)
	body := append(domain.Object{{Key: "channel", Value: channel}, {Key: "unfurl_links", Value: false}}, message...)
	status, answer, err := c.send(apiURL, body, c.token, "could not post to Slack")
	if err != nil {
		span.Fail(spanError)
		return err
	}
	var said any
	if len(answer) <= longestAnswer {
		said, err = domain.Decode(answer)
	}
	if err != nil || len(answer) > longestAnswer {
		span.Fail(spanError)
		return Error("could not post to Slack: JSONDecodeError")
	}
	span.Set(telemetry.Number(statusCode, status))
	fields, _ := said.(domain.Object)
	ok, _ := fields.Get("ok")
	if status == http.StatusOK && httpcall.Truthy(ok) {
		return nil
	}
	if why, isText := valueOf(fields, "error").(string); isText {
		return Error("Slack refused the message: " + domain.Visible(domain.Truncate(why, 64)))
	}
	return Error("Slack refused the message: " + strconv.Itoa(status))
}

func valueOf(fields domain.Object, name string) any {
	value, _ := fields.Get(name)
	return value
}

// responseURL is Slack's host for response URLs over https, then nothing, or a path, query
// or fragment in which a "%" starts an escape. No user name, no port, and no other host.
// It is matched against visible ASCII only, where letters fold as A to Z and no further.
var responseURL = regexp.MustCompile(`^(?i:https://hooks\.slack\.com)(?:[/?#](?:[!-$&-~]|%[0-9A-Fa-f]{2})*)?$`)

// IsResponseURL reports whether this is an address on Slack's host for response URLs,
// over https, with no port, user name or password, and nothing in it but visible ASCII.
func IsResponseURL(address string) bool {
	_, isSlacks := slacksOwn(address)
	return isSlacks
}

// slacksOwn is the address to answer a press at, if it is one IsResponseURL describes. The
// host that is called is the one written here, whatever way the request spelled it.
func slacksOwn(address string) (string, bool) {
	for i := 0; i < len(address); i++ {
		if address[i] < '!' || address[i] > '~' {
			return "", false
		}
	}
	if !responseURL.MatchString(address) {
		return "", false
	}
	rest, _, _ := strings.Cut(address[len("https://")+len(responseHost):], "#")
	return "https://" + responseHost + rest, true
}

// Respond answers a button press through the URL Slack gave with it. Only a Slack response
// URL is called, whatever the request said, and the bot token is not sent with it. Its
// error is an Error.
func (c *Client) Respond(ctx context.Context, responseURL string, message domain.Object) error {
	address, isSlacks := slacksOwn(responseURL)
	if !isSlacks {
		return Error("the response URL is not Slack's")
	}
	span := begin(ctx, "Slack response_url")
	defer span.Done(nil)
	status, _, err := c.send(address, message, "", "could not answer in Slack")
	if err != nil {
		span.Fail(spanError)
		return err
	}
	span.Set(telemetry.Number(statusCode, status))
	if status != http.StatusOK {
		return Error("Slack refused the answer: " + strconv.Itoa(status))
	}
	return nil
}

// Close lets go of the connections the client keeps open.
func (c *Client) Close() { c.http.CloseIdleConnections() }

// Notifier posts each change that awaits approval to the operators' channel.
//
// Posting runs in the background and its failures are logged, never returned: a Slack
// outage leaves the terminal and the approval page working, and slows no preview.
type Notifier struct {
	client  *Client
	channel string
	log     *slog.Logger
	posting sync.WaitGroup
}

// NewNotifier makes a Notifier that posts to channel.
func NewNotifier(client *Client, channel string, log *slog.Logger) *Notifier {
	return &Notifier{client: client, channel: channel, log: log}
}

// AwaitingApproval posts the change, and returns before it is posted.
func (n *Notifier) AwaitingApproval(ctx context.Context, pending domain.PendingChange) {
	n.posting.Add(1)
	go func() {
		defer n.posting.Done()
		defer func() {
			if recover() != nil { // whatever it was is not written down: it may hold the note
				n.log.Error("could not make the Slack message for a change", "change", pending.ChangeID)
			}
		}()
		if err := n.client.Post(ctx, n.channel, ChangeMessage(pending, nil, "")); err != nil {
			n.log.Warn("change not posted to Slack", "change", pending.ChangeID, "reason", err)
		}
	}()
}

// Wait returns once every post begun has ended. Each ends within the client's time limit.
func (n *Notifier) Wait() { n.posting.Wait() }
