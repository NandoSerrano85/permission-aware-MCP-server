// Package push is approval by push: the identity provider asks an operator on their own
// device (CIBA).
//
// When a change is previewed, the server asks the authorization server to reach an operator
// whose scope entry has push_approvals = true, and polls for the answer in the background.
// An approval counts only with an ID token, signed by the issuer for this client, whose sub
// is the operator who was asked.
//
// What the operator approves must be what they were shown. A phone shows the binding
// message, 64 characters at most, so by default only a change that fits in it whole is
// pushed: a state change with no work note, not high risk. TICKET_MCP_CIBA_SHOWS_DETAILS
// says the operator's app also shows authorization_details, and every change is then pushed
// with all of it. Nothing is ever cut short to make it fit.
//
// A push has no screen to hand a one-time token to. When a push completes an approval, the
// change is released to the person it was proposed for: their agent commits it by its id.
// The stored token is derived from the client secret, which is never stored, so someone who
// can rewrite the state store cannot alter a released change and keep it released.
//
// One push at a time per operator (in each server process), a few a minute per operator and
// per requester (across them), and none for ten minutes after one is rejected: an agent must
// not be able to nag a phone until someone presses yes.
package push

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/ciba"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

const (
	session = "push"
	// Auth0 uses push only up to five minutes, and the others default to it.
	maxLifetime = 300
	minLifetime = 30

	perOperatorAMinute    = 2
	perRequesterAMinute   = 3
	afterRejectionSeconds = 600
	failuresBeforeGivenUp = 3
	slowDownBy            = 5
	// A provider may end a request this many seconds early: it may keep time in whole seconds,
	// and the machine that ends a request may not agree about the time with the one that took it.
	margin = 3
	// What an answer does to the store is tried this often, a second after the first fault and
	// then twice as long each time, but nothing is tried again once the answer is this many
	// seconds old, or this many while the server is stopping. The store may take ten seconds
	// to fail once.
	storeTries      = 5
	storeSeconds    = 30
	stoppingSeconds = 5
)

// The characters every provider accepts in a binding message (Auth0 is the strictest).
var bindingMessage = regexp.MustCompile(`\A[A-Za-z0-9+\-_.,:#]{1,64}\z`)

// message is the binding message and the details to push, or false if this change cannot be
// shown whole on the operator's device.
func message(p domain.PendingChange, showsDetails bool) (binding string, details []any, shown bool) {
	state, note := p.Change.State, p.Change.WorkNote
	if !showsDetails {
		if state == nil || note != nil || p.Risk == domain.High {
			return "", nil, false
		}
		binding = p.TicketNumber + ":set:" + strings.ReplaceAll(*state, " ", "_") + ":for:" + p.User
		return binding, nil, bindingMessage.MatchString(binding)
	}
	binding = p.TicketNumber + ":see_details:for:" + p.User
	var setState, workNote any
	if state != nil {
		setState = domain.Visible(*state)
	}
	if note != nil {
		// Line by line, so that nothing hidden in the note stays hidden.
		lines := strings.Split(*note, "\n")
		for i, line := range lines {
			lines[i] = domain.Visible(line)
		}
		workNote = strings.Join(lines, "\n")
	}
	return binding, []any{domain.Object{
		{Key: "type", Value: "ticket_change"},
		{Key: "change_id", Value: p.ChangeID},
		{Key: "ticket", Value: domain.Visible(p.TicketNumber)},
		{Key: "requested_by", Value: domain.Visible(p.User)},
		{Key: "risk", Value: p.Risk},
		{Key: "approvals_needed", Value: p.ApprovalsNeeded},
		{Key: "set_state", Value: setState},
		{Key: "work_note", Value: workNote},
	}}, bindingMessage.MatchString(binding)
}

// Config is what push approvals are made of.
type Config struct {
	Settings ciba.Settings
	Client   *ciba.Client
	Policy   *domain.ScopePolicy
	State    ports.StateStore
	Issuer   string
	// Verify checks an ID token issued to this client since asked, and says who it is about.
	Verify func(idToken string, asked float64) (subject string, err error)
	Clock  service.Clock
	Log    *slog.Logger
}

// request is one push that awaits its operator's answer.
type request struct {
	operator, subject string
	shown             domain.PendingChange
	started           ciba.Started
	asked, deadline   float64
	begun             time.Time // asked, on the clock that nobody can set
}

// Approvals sends pushes, follows each to its answer and records the approvals.
type Approvals struct {
	Config
	stopping  chan struct{}
	following sync.WaitGroup

	mu     sync.Mutex      // guards what follows, and adding to following
	asked  map[string]bool // operators with a push still unanswered
	closed bool

	// What a test puts something else in place of.
	now     func() time.Time // only for the time between two of them, which nobody can set
	spawn   func(func())
	wait    func(seconds float64) (stopping bool)
	shuffle func(names []string)
}

// New makes Approvals. Close it before the state is closed.
func New(config Config) *Approvals {
	p := &Approvals{Config: config, stopping: make(chan struct{}), asked: map[string]bool{}}
	p.now = time.Now
	p.spawn = func(follow func()) { go follow() }
	p.wait = p.waitFor
	p.shuffle = func(names []string) {
		rand.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
	}
	return p
}

// waitFor waits between polls, and reports whether the server is stopping.
func (p *Approvals) waitFor(seconds float64) bool {
	timer := time.NewTimer(time.Duration(seconds * float64(time.Second)))
	defer timer.Stop()
	select {
	case <-p.stopping:
		return true
	case <-timer.C:
		return false
	}
}

// Close stops following, and returns once nothing uses the state any more. An unanswered
// push then approves nothing.
func (p *Approvals) Close() {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.stopping)
	}
	p.mu.Unlock()
	p.following.Wait()
}

// ReleaseToken is the token of a change a push released. Only this server can compute it,
// and it is never sent to anyone.
func (p *Approvals) ReleaseToken(changeID string) string {
	mac := hmac.New(sha256.New, []byte(p.Settings.ClientSecret))
	mac.Write([]byte("ticket-mcp release " + changeID))
	return hex.EncodeToString(mac.Sum(nil))
}

// Released reports whether a push completed this change's approval.
func (p *Approvals) Released(pending domain.PendingChange) bool {
	expected := domain.HashToken(p.ReleaseToken(pending.ChangeID), pending.Fingerprint)
	return pending.TokenHash != nil && hmac.Equal([]byte(*pending.TokenHash), []byte(expected))
}

// --- sending -----------------------------------------------------------------------------

// Send asks as many operators as the change needs, as far as limits allow, and returns how
// many were asked. What goes wrong is logged and no more: a push must never cost a preview.
func (p *Approvals) Send(pending domain.PendingChange) int {
	binding, details, shown := message(pending, p.Settings.ShowsDetails)
	now := p.Clock()
	lifetime := int(min(maxLifetime, pending.ExpiresAt-now))
	if !shown || lifetime < minLifetime {
		return 0
	}
	until, held, err := p.State.HeldUntil("push:" + pending.User)
	if err != nil {
		p.unsent(pending.ChangeID, err)
		return 0
	}
	if held && until > now {
		return 0
	}
	sent := 0
	for _, operator := range p.candidates(pending) {
		if sent >= pending.ApprovalsNeeded {
			break
		}
		asked, err := p.ask(operator, pending, binding, details, lifetime)
		if asked {
			sent++
		}
		if err == nil {
			continue
		}
		p.unsent(pending.ChangeID, err)
		var refused *ciba.Error
		if !errors.As(err, &refused) || refused.Transient {
			break // the state or the provider is unwell: do not try the others
		}
	}
	return sent
}

func (p *Approvals) unsent(changeID string, reason error) {
	p.Log.Warn("push not sent", "change", changeID, "reason", reason)
}

// candidates are who may be asked: the person the agent acts for first, when they may
// approve their own change, since they are the one waiting; then the others in any order.
func (p *Approvals) candidates(pending domain.PendingChange) []string {
	var able []string
	for name, scope := range p.Policy.Users {
		if scope.PushApprovals && scope.MayApprove && (pending.Risk != domain.High || name != pending.User) {
			able = append(able, name)
		}
	}
	p.shuffle(able)
	if i := slices.Index(able, pending.User); i > 0 {
		able = slices.Insert(slices.Delete(able, i, i+1), 0, pending.User)
	}
	return able
}

// ask pushes to one operator, who has no other push to answer.
func (p *Approvals) ask(operator string, pending domain.PendingChange, binding string, details []any,
	lifetime int) (asked bool, err error) {
	p.mu.Lock()
	if p.closed || p.asked[operator] {
		p.mu.Unlock()
		return false, nil
	}
	p.asked[operator] = true
	p.following.Add(1)
	p.mu.Unlock()
	defer func() {
		if !asked {
			p.answered(operator)
		}
	}()
	return p.start(operator, pending, binding, details, lifetime)
}

func (p *Approvals) answered(operator string) {
	p.mu.Lock()
	delete(p.asked, operator)
	p.mu.Unlock()
	p.following.Done()
}

func (p *Approvals) withinLimits(operator, requester string, now float64) (bool, error) {
	limits := []ports.RateKey{
		{Key: "push-from:" + requester, Limit: perRequesterAMinute},
		{Key: "push-to:" + operator, Limit: perOperatorAMinute},
	}
	window := now - math.Mod(now, 60)
	counts, err := p.State.CountCalls(limits, window, window-60)
	if err != nil {
		return false, err
	}
	return len(counts) == len(limits) && counts[len(counts)-1] <= limits[len(limits)-1].Limit, nil
}

func (p *Approvals) start(operator string, pending domain.PendingChange, binding string, details []any,
	lifetime int) (bool, error) {
	now, begun := p.Clock(), p.now()
	if within, err := p.withinLimits(operator, pending.User, now); err != nil || !within {
		return false, err
	}
	scope := p.Policy.Users[operator]
	hint := scope.PushLoginHint
	if hint == "" {
		hint = domain.Canonical.Encode(domain.Object{
			{Key: "format", Value: "iss_sub"}, {Key: "iss", Value: p.Issuer}, {Key: "sub", Value: scope.Subject}})
	}
	started, err := p.Client.Start(hint, binding, lifetime, details)
	if err != nil {
		return false, errors.Join(err, p.audit(operator, pending.ChangeID, "push-failed", "not sent: "+err.Error()))
	}
	// A push that cannot be written down is not followed, so it approves nothing.
	if err := p.audit(operator, pending.ChangeID, "push-sent", "asked on their device"); err != nil {
		return false, err
	}
	made := request{operator: operator, subject: scope.Subject, shown: pending, started: started,
		asked: now, deadline: now + min(float64(lifetime), started.ExpiresIn), begun: begun}
	p.spawn(func() { p.follow(made) })
	return true, nil
}

// --- following ---------------------------------------------------------------------------

func (p *Approvals) follow(r request) {
	defer p.answered(r.operator)
	defer func() {
		if recover() != nil { // whatever it was is not written down: it may hold the note
			p.Log.Error("following a push failed", "change", r.shown.ChangeID)
		}
	}()
	if err := p.poll(r); err != nil {
		p.Log.Error("following a push failed", "change", r.shown.ChangeID, "reason", err)
	}
}

// at is the time for a push's deadline. The server's clock may be set back while the push
// waits, which must not give it longer than the provider does. The other clock may stand
// still while the machine sleeps. The later of the two is right in both cases. If the
// server's clock is set forward, the push ends early, and approves and rejects nothing.
func (p *Approvals) at(r request) float64 {
	return max(p.Clock(), r.asked+p.now().Sub(r.begun).Seconds())
}

// poll asks for the answer until there is one, or the time for it is over. A change that was
// approved some other way can still be rejected here until it is committed, and one that was
// committed is asked about only until it is known whether the answer was already no.
func (p *Approvals) poll(r request) error {
	changeID := r.shown.ChangeID
	interval, failures := r.started.Interval, 0
	end := func(outcome, detail string) error { return p.record(p.now(), r, outcome, detail) }
	// No push lasts longer than maxLifetime, so no longer wait could end in a poll.
	for !p.wait(min(interval, maxLifetime)) {
		over := p.at(r) >= r.deadline
		pending, err := p.State.Pending(changeID)
		if err != nil {
			if over {
				return errors.Join(err, end("push-failed", "given up: the state store cannot be read"))
			}
			p.Log.Warn("a pushed change could not be read, and will be again", "change", changeID, "reason", err)
			continue
		}
		if pending == nil || domain.WasRejected(pending.Outcome) {
			p.Log.Info("a push was let go: its change was rejected, or is no longer kept", "change", changeID)
			return nil
		}
		if over {
			return end("push-expired", "not answered in time")
		}
		answer, err := p.Client.Poll(r.started.RequestID)
		if err != nil {
			failures++
			if ciba.IsTransient(err) && failures < failuresBeforeGivenUp {
				p.Log.Warn("a push could not be asked after, and will be again", "change", changeID, "reason", err)
				continue
			}
			p.Log.Warn("push given up", "change", changeID, "reason", err)
			return end("push-failed", "given up: "+err.Error())
		}
		failures = 0
		switch answer.Status {
		case ciba.SlowDown:
			interval += slowDownBy
		case ciba.Expired:
			return end("push-expired", "not answered in time")
		case ciba.Rejected:
			// The provider's time to answer began no earlier than this server's, so a no that
			// is back before it can have ended is not about its end. CIBA then means that the
			// person refused. Later, some providers say the same when nobody answered.
			if p.at(r) < r.deadline-margin {
				return p.reject(r)
			}
			return end("push-expired", "not answered")
		case ciba.Approved:
			return p.approve(r, answer.IDToken, pending.UsedAt != nil || pending.TokenHash != nil)
		default:
			if pending.UsedAt != nil {
				p.Log.Info("a push was let go: its change is committed", "change", changeID)
				return nil
			}
		}
	}
	return nil
}

// approve records a yes. One that comes when the change is already decided records nothing,
// but whoever gave it is still checked: a token for someone else must not go unseen.
func (p *Approvals) approve(r request, idToken string, decided bool) error {
	began, changeID := p.now(), r.shown.ChangeID
	subject, err := p.Verify(idToken, r.asked)
	if err == nil && subject != r.subject {
		err = errors.New("it is for someone other than the person asked")
	}
	if err != nil {
		p.Log.Warn("an ID token was refused", "change", changeID, "reason", err)
		return p.record(began, r, "refused",
			"the ID token is not valid, or is for someone other than the person asked")
	}
	if decided {
		p.Log.Info("push approval not needed: the change was already decided", "change", changeID)
		return nil
	}
	// Trying again approves no more than the first try would have: everything is checked anew,
	// and an operator approves a change once. A fault halfway can still lose the approval.
	var final, fault error
	unsaved := p.persist(began, func() error {
		err := service.ReleaseAsShown(context.Background(), p.State, changeID, r.operator, r.shown.Fingerprint, p.Policy.Limits, p.Clock,
			session, p.ReleaseToken(changeID))
		var refused service.ApprovalError
		if errors.As(err, &refused) || errors.Is(err, service.ErrUnknownChange) {
			final = err
			return nil
		}
		if err != nil {
			fault = err
		}
		return err
	})
	if final == nil {
		return unsaved
	}
	p.Log.Info("push approval not recorded", "change", changeID, "reason", final)
	return fault
}

// persist does something to the store, again if it fails, and returns the last fault. began
// is when the answer that asks for it came. When the server is stopping it does not wait in
// between. What the store did without saying so is done again: the audit log can then hold
// the same line twice, which is better than not at all.
func (p *Approvals) persist(began time.Time, step func() error) error {
	for try, wait := 1, 1.0; ; try, wait = try+1, wait*2 {
		err := step()
		if err == nil || try == storeTries {
			return err
		}
		limit := storeSeconds * time.Second
		if p.wait(wait) {
			limit = stoppingSeconds * time.Second
		}
		if p.now().Sub(began) >= limit {
			return err
		}
	}
}

// record writes how a push ended to the audit log.
func (p *Approvals) record(began time.Time, r request, outcome, detail string) error {
	return p.persist(began, func() error { return p.audit(r.operator, r.shown.ChangeID, outcome, detail) })
}

// reject closes the change and pauses pushes for whoever proposed it. Closing comes first:
// until then an approval given elsewhere can be committed. Each step is tried again if it
// fails, and taken whatever became of the one before, as a rejection must not be lost to a
// passing fault.
func (p *Approvals) reject(r request) error {
	began, now, changeID, requester := p.now(), p.Clock(), r.shown.ChangeID, r.shown.User
	claimed, faults := false, 0
	unclosed := p.persist(began, func() (err error) {
		if claimed, err = p.State.CloseWith(changeID, domain.KeptRefusal(domain.Rejected), now); err != nil {
			faults++
		}
		return err
	})
	var closed *domain.PendingChange
	var unread error
	if claimed || (unclosed == nil && faults > 0) {
		// Nobody can approve it any more, so this is what the no found.
		unread = p.persist(began, func() (err error) {
			closed, err = p.State.Pending(changeID)
			return err
		})
	}
	if closed != nil && closed.UsedAt != nil && *closed.UsedAt == now && domain.WasRejected(closed.Outcome) {
		claimed = true // also by a try that the store said had failed
	}
	unpaused := p.persist(began, func() error { return p.State.Hold("push:"+requester, now+afterRejectionSeconds) })
	// For the rubber-stamp count, a look that did not end in approval. If this operator had
	// approved the change some other way, that approval stays on the count.
	unshown := p.persist(began, func() error { return service.ShowTo(p.State, r.shown, r.operator, session, now) })
	what := "rejected on their device"
	switch {
	case unclosed != nil:
		what += ", but the change could not be closed"
	case !claimed && unread != nil:
		what += ", but whether that closed the change is not known"
	case !claimed:
		what += " after the change was committed or closed"
	case closed != nil && closed.TokenHash != nil && (closed.TokenExpiresAt == nil || now < *closed.TokenExpiresAt):
		what += ", which overrules the approval the change had"
	}
	pause := fmt.Sprintf("no pushes for '%s' for %d minutes", domain.Visible(requester), afterRejectionSeconds/60)
	if unpaused != nil {
		pause = fmt.Sprintf("pushes for '%s' could not be paused", domain.Visible(requester))
	}
	return errors.Join(unclosed, unread, unpaused, unshown, p.record(began, r, "refused", what+"; "+pause))
}

func (p *Approvals) audit(operator, changeID, outcome, detail string) error {
	_, err := p.State.AppendAudit(p.Clock(), session, operator, "approve",
		domain.HashArguments(domain.Object{{Key: "change_id", Value: changeID}}), outcome,
		"push: "+changeID+": "+detail)
	return err
}
