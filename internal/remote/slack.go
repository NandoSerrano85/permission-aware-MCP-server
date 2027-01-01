package remote

// Approving from Slack: the endpoint Slack calls when an operator presses Approve.
//
// Slack signs every request with the app's signing secret. A request whose signature does
// not match, or whose timestamp is more than five minutes from now, is refused before its
// body is read for anything else, so a forged press approves nothing. A copy of a real
// press, sent again in those five minutes, is the same operator approving the same change
// once more: it approves nothing more, and is written to the audit log as pressed again.
//
// A signed request that is not what Slack sends for an interaction is refused with 400 and
// logged. An interaction of another kind, or a press of another button, is answered 200.
//
// The person pressing is named by Slack's member id, which must be a scope-file user's
// slack_user, with may_approve. The button carries the change's fingerprint as it was when
// the message was posted; if the stored change differs, nothing is approved.
//
// The one-time token, when this press completes the approval, is sent to the presser
// alone, as an ephemeral message through the response URL Slack gave. It passes through
// Slack's servers on the way: the terminal and the approval page keep it off them.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/slack"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

const (
	slackPath = "/slack/actions"
	// What the endpoint refuses is audited under this session, and an approval from Slack is
	// kept as from this channel. The audit line of an approval is the operator's, as it is
	// for one given at the terminal or the page.
	slackSession = "slack"
	// The longest request read. A press carries the message it was pressed in.
	maxPress = 64 << 10
)

// SlackAnswers is the one call the endpoint makes to Slack.
type SlackAnswers interface {
	// Respond answers a press at the URL Slack gave with it, and at no other.
	Respond(ctx context.Context, responseURL string, message domain.Object) error
}

// Slack is what approving in Slack needs.
type Slack struct {
	Settings slack.Settings
	Answers  SlackAnswers
}

// reply is one message to send to Slack about a press, and where.
type reply struct {
	url     string
	message domain.Object
}

// slackActions serves the endpoint, bound to one state store and scope file.
type slackActions struct {
	path     string
	settings slack.Settings
	answers  SlackAnswers
	scopes   *domain.ScopePolicy
	state    ports.StateStore
	clock    service.Clock
	log      *slog.Logger
	sending  sync.WaitGroup
	gate     sync.Mutex
}

func newSlackActions(config Slack, path string, base service.Config, log *slog.Logger) (*slackActions, error) {
	settings := config.Settings
	if settings.BotToken == "" || settings.SigningSecret == "" || settings.Channel == "" ||
		settings.TeamID == "" || config.Answers == nil {
		return nil, unsafe("Slack approvals need a bot token, a signing secret, a channel and a workspace")
	}
	return &slackActions{path: path, settings: settings, answers: config.Answers, scopes: base.Policy, state: base.State,
		clock: base.Clock, log: log}, nil
}

// serve answers a request for the endpoint's path, and reports whether it was one.
func (s *slackActions) serve(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	if path != s.path {
		if strings.TrimRight(path, "/") != s.path {
			return false
		}
		// The same answer as for /mcp/, and what the Python server's router gives.
		w.Header().Set("Location", (&url.URL{Path: s.path, RawQuery: r.URL.RawQuery}).String())
		w.Header().Set("Content-Length", "0") // which Go leaves out of the answer to a HEAD
		w.WriteHeader(http.StatusTemporaryRedirect)
		return true
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		plain(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return true
	}
	// Nothing but the length of the body counts until its signature has been checked.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPress))
	var tooLong *http.MaxBytesError
	switch {
	case errors.As(err, &tooLong):
		s.log.Warn("Slack action refused: longer than a press is read")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return true
	case errors.Is(err, os.ErrDeadlineExceeded): // the server's limit on sending a request
		w.WriteHeader(http.StatusRequestTimeout)
		return true
	case err != nil: // the client went away
		w.WriteHeader(http.StatusBadRequest)
		return true
	}
	if !slack.SignatureIsValid(s.settings.SigningSecret, r.Header.Get("X-Slack-Request-Timestamp"), body,
		r.Header.Get("X-Slack-Signature"), s.clock()) {
		s.log.Warn("Slack action refused: bad or old signature")
		w.WriteHeader(http.StatusUnauthorized)
		return true
	}
	// Signed by Slack, and not what Slack sends: refused, and said in the log.
	refused := func(why string) bool {
		s.log.Warn("Slack action refused: " + why)
		w.WriteHeader(http.StatusBadRequest)
		return true
	}
	payload, read := pressIn(body)
	if !read {
		return refused("no payload that can be read")
	}
	press, _ := payload.(domain.Object)
	kind, isText := member(press, "type").(string)
	if !isText {
		return refused("not an interaction")
	}
	if kind != "block_actions" {
		s.log.Info("Slack interaction ignored: not a press of a button")
		w.WriteHeader(http.StatusOK)
		return true
	}
	action, isPress := approveAction(press)
	if !isPress {
		return refused(anotherShape)
	}
	if action == nil {
		s.log.Info("Slack interaction ignored: a press of another button")
		w.WriteHeader(http.StatusOK)
		return true
	}
	answerAt, isText := member(press, "response_url").(string)
	if !isText || !objectOrNone(press, "team") || !objectOrNone(press, "user") {
		return refused(anotherShape)
	}
	// Before anything is approved: an approval whose token could be sent nowhere would be
	// spent for nothing.
	if !slack.IsResponseURL(answerAt) {
		return refused("a press to be answered somewhere that is not Slack's")
	}
	replies, err := s.handle(r.Context(), w, press, action)
	if err != nil {
		s.log.Error("a press in Slack could not use the state store", "error", err)
		plain(w, http.StatusInternalServerError, "Internal Server Error")
		return true
	}
	// Slack is answered first, and told the rest afterwards: it waits three seconds.
	w.WriteHeader(http.StatusOK)
	if len(replies) > 0 {
		s.gate.Lock() // never while finish waits: a WaitGroup is not to be added to then
		s.sending.Add(1)
		s.gate.Unlock()
		go s.send(r.Context(), replies) // which tells the trace, and does not stop it
	}
	return true
}

// finish returns once Slack has been told what came of every press answered so far, or
// could not be.
func (s *slackActions) finish() {
	s.gate.Lock()
	defer s.gate.Unlock()
	s.sending.Wait()
}

// pressIn is the JSON in the "payload" of a form, as the Python server reads one: the
// body is UTF-8, fields are split at "&" only, one without a value is passed over, and of
// a name given twice the first counts.
func pressIn(body []byte) (any, bool) {
	if !utf8.Valid(body) {
		return nil, false
	}
	for _, pair := range strings.Split(string(body), "&") {
		name, value, hasValue := strings.Cut(pair, "=")
		if !hasValue || value == "" || unquote(name, false) != "payload" {
			continue
		}
		payload, err := domain.Decode([]byte(unquote(value, false)))
		return payload, err == nil
	}
	return nil, false
}

const anotherShape = "a press of another shape"

// approveAction is the first press of the Approve button among the actions of a press, or
// nil if it is a press of other buttons. It is not a press at all if its actions are not
// a list of objects.
func approveAction(press domain.Object) (domain.Object, bool) {
	actions, isList := member(press, "actions").([]any)
	if !isList {
		return nil, false
	}
	var found domain.Object
	for _, each := range actions {
		action, isObject := each.(domain.Object)
		if !isObject {
			return nil, false
		}
		if id, _ := member(action, "action_id").(string); found == nil && id == slack.ApproveAction {
			found = action
		}
	}
	return found, true
}

// objectOrNone reports whether a member of the press is an object, or is null or absent.
func objectOrNone(press domain.Object, name string) bool {
	switch member(press, name).(type) {
	case nil, domain.Object:
		return true
	}
	return false
}

func member(object domain.Object, name string) any {
	value, _ := object.Get(name)
	return value
}

// idIn is the "id" of the object that is a member of the press, or nil.
func idIn(press domain.Object, name string) any {
	inner, _ := member(press, name).(domain.Object)
	return member(inner, "id")
}

// pyRepr is Python's repr() of a value read from JSON, and pyStr its str(): how the
// Python server writes a member id or a button's value that is not text.
func pyRepr(value any) string {
	switch value := value.(type) {
	case nil:
		return "None"
	case bool:
		if value {
			return "True"
		}
		return "False"
	case string:
		return domain.Repr(value)
	case json.Number:
		return domain.NumberText(value)
	case []any:
		items := make([]string, len(value))
		for i, item := range value {
			items[i] = pyRepr(item)
		}
		return "[" + strings.Join(items, ", ") + "]"
	case domain.Object:
		items := make([]string, len(value))
		for i, field := range value {
			items[i] = domain.Repr(field.Key) + ": " + pyRepr(field.Value)
		}
		return "{" + strings.Join(items, ", ") + "}"
	}
	return "nan" // the one float64 that is decoded
}

func pyStr(value any) string {
	if text, isText := value.(string); isText {
		return text
	}
	return pyRepr(value)
}

func ephemeral(text string) domain.Object {
	return domain.Object{{Key: "response_type", Value: "ephemeral"}, {Key: "replace_original", Value: false},
		{Key: "text", Value: text}}
}

// handle is what to send back about a press of the Approve button, and where. Nothing in
// a payload makes it fail: an error is the state store's.
func (s *slackActions) handle(ctx context.Context, w http.ResponseWriter, press, action domain.Object) ([]reply, error) {
	responseURL, _ := member(press, "response_url").(string)
	answer := func(text string) []reply { return []reply{{responseURL, ephemeral(text)}} }
	refuse := func(who, detail, text string) ([]reply, error) {
		if _, err := s.state.AppendAudit(s.clock(), slackSession, who, "approve",
			domain.HashArguments(domain.Object{}), "refused", "slack: "+detail); err != nil {
			return nil, err
		}
		return answer(text), nil
	}
	team, _ := idIn(press, "team").(string)
	presser := idIn(press, "user")
	memberID, isMember := presser.(string)
	if team != s.settings.TeamID || !isMember {
		return refuse("slack:"+domain.Truncate(pyStr(presser), 32), "a press from another Slack workspace",
			"This workspace cannot approve changes here.")
	}
	user, known := s.scopes.UserForSlack(memberID)
	if !known || !s.scopes.Users[user].MayApprove {
		who := user
		if !known {
			who = "slack:" + domain.Truncate(memberID, 32)
		}
		return refuse(who, "not an operator", "You are not an operator on this server.")
	}
	if logged, isLogged := w.(*recorder); isLogged {
		logged.user = user
	}
	value := ""
	if given, has := action.Get("value"); has {
		value = pyStr(given)
	}
	changeID, fingerprint, _ := strings.Cut(value, ":")
	err := error(service.ErrUnknownChange)
	var progress service.Progress
	// The server makes every id it stores in this form: no other is looked for.
	if strings.HasPrefix(changeID, "chg_") && domain.Length(changeID) <= changeIDMax {
		progress, err = service.ApproveAsShown(ctx, s.state, changeID, user, fingerprint, s.scopes.Limits, s.clock,
			slackSession, slackSession)
	}
	var cannot service.ApprovalError
	switch {
	case errors.Is(err, service.ErrUnknownChange):
		return answer("Not approved: " + err.Error() + "."), nil
	case errors.As(err, &cannot):
		if err := s.notePressedAgain(changeID, user, fingerprint); err != nil {
			return nil, err
		}
		return answer("Not approved: " + err.Error() + "."), nil
	case err != nil:
		return nil, err
	}
	replies := answer(s.privateAnswer(progress))
	pending, err := s.state.Pending(changeID)
	if err != nil {
		return nil, err
	}
	if pending == nil {
		return replies, nil
	}
	// The channel message again, showing who has approved, for everyone.
	approvers, err := s.state.Approvals(changeID)
	if err != nil {
		return nil, err
	}
	done := ""
	if pending.TokenHash != nil {
		done = "Approved by " + strings.Join(visibleNames(approvers), ", ") + ". The token was sent to the last of them."
	}
	update := append(domain.Object{{Key: "replace_original", Value: true}},
		slack.ChangeMessage(*pending, approvers, done)...)
	return append(replies, reply{responseURL, update}), nil
}

// notePressedAgain logs a press of a change's own button that could approve nothing more:
// the operator has approved it already, or it is already approved. A copy of a real
// press, sent again, is one.
func (s *slackActions) notePressedAgain(changeID, user, fingerprint string) error {
	pending, err := s.state.Pending(changeID)
	if err != nil || pending == nil || pending.Fingerprint != fingerprint {
		return err
	}
	if pending.TokenHash == nil && pending.UsedAt == nil {
		approvers, err := s.state.Approvals(changeID)
		if err != nil || !slices.Contains(approvers, user) {
			return err
		}
	}
	_, err = s.state.AppendAudit(s.clock(), slackSession, user, "approve",
		domain.HashArguments(domain.Object{{Key: "change_id", Value: changeID}}), "refused",
		"slack: "+changeID+" pressed again; nothing more was approved")
	return err
}

func visibleNames(names []string) []string {
	shown := make([]string, len(names))
	for i, name := range names {
		shown[i] = domain.Visible(name)
	}
	return shown
}

// privateAnswer is what only the operator who pressed is told.
func (s *slackActions) privateAnswer(progress service.Progress) string {
	if progress.Token == "" {
		return fmt.Sprintf("Your approval is recorded (%d of %d). %d more operator(s) must approve it; the "+
			"last of them is given the token. Nothing has been written.",
			len(progress.Approvers), progress.Needed, progress.Needed-len(progress.Approvers))
	}
	return fmt.Sprintf("Approved by %s. One-time token, valid %d minutes, for this change only:\n`%s`\n"+
		"Give it to the person who asked for the change. Only you can see this message.",
		strings.Join(visibleNames(progress.Approvers), " and "), s.scopes.Limits.ApprovalTokenMinutes, progress.Token)
}

// send tells Slack what came of a press. What cannot be sent is logged: its reason never
// holds the address or the message.
func (s *slackActions) send(ctx context.Context, replies []reply) {
	defer s.sending.Done()
	for _, each := range replies {
		if err := s.answers.Respond(ctx, each.url, each.message); err != nil {
			s.log.Warn("Slack answer not sent", "reason", err)
		}
	}
}
