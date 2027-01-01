package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/ciba"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/slack"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/push"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/remote"
)

// How long requests under way may take to finish once the server is told to stop.
const stopWithin = 30 * time.Second

// list reads a setting that holds several values, with commas between them.
func (a *App) list(name string) []string {
	var items []string
	for _, item := range strings.Split(a.Getenv(name), ",") {
		if item = domain.Strip(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}

// remoteConfig is remote mode's settings. tenant is set when one server serves several,
// each at its own path.
func (a *App) remoteConfig(tenant string) (remote.Config, error) {
	var missing []string
	for _, name := range []string{"TICKET_MCP_PUBLIC_URL", "TICKET_MCP_ISSUER", "TICKET_MCP_JWKS_URL"} {
		if a.Getenv(name) == "" {
			missing = append(missing, name)
		}
	}
	if missing != nil {
		return remote.Config{}, problem("remote mode needs %s", strings.Join(missing, ", "))
	}
	config := remote.Config{
		Tenant:    tenant,
		PublicURL: a.Getenv("TICKET_MCP_PUBLIC_URL"), Issuer: a.Getenv("TICKET_MCP_ISSUER"),
		JWKSURL:    a.Getenv("TICKET_MCP_JWKS_URL"),
		Algorithms: a.list("TICKET_MCP_ALGORITHMS"), AllowedOrigins: a.list("TICKET_MCP_ALLOWED_ORIGINS"),
		// Without a client for it there is no approval page.
		ApprovalClientID:       a.Getenv("TICKET_MCP_APPROVAL_CLIENT_ID"),
		ApprovalConnectOrigins: a.list("TICKET_MCP_APPROVAL_CONNECT_ORIGINS"),
	}
	if err := config.Check(); err != nil {
		return remote.Config{}, cliError(err.Error())
	}
	return config, nil
}

// address is where to listen: this machine only, unless told otherwise.
func address(options map[string]string) (string, error) {
	host, port := "127.0.0.1", 8000
	if given, set := options["--host"]; set {
		host = given
	}
	if given, set := options["--port"]; set {
		var err error
		if port, err = strconv.Atoi(given); err != nil {
			return "", problem("argument --port: invalid int value: %s", domain.Repr(given))
		}
	}
	if port < 1 || port > 65535 {
		return "", problem("the port must be between 1 and 65535")
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// serveHTTP serves every user whose requests carry an access token, until it is told to stop.
func (a *App) serveHTTP(options map[string]string) error {
	if a.Getenv("TICKET_MCP_USER") != "" {
		return problem("TICKET_MCP_USER is not used in remote mode, where each request's token names its user; unset it")
	}
	at, err := address(options)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(a.Stderr, nil))
	var (
		front    front
		closeAll func()
		where    slog.Attr
	)
	if a.Getenv(tenantsVariable) != "" {
		var tenants *remote.Tenants
		if tenants, closeAll, err = a.tenants(log); err == nil {
			front, where = tenants, slog.String("tenants", strings.Join(tenants.Names(), ","))
		}
	} else if a, err = a.selected(); err == nil {
		where = slog.String("public_url", a.Getenv("TICKET_MCP_PUBLIC_URL"))
		var settings *remoteSettings
		if settings, err = a.remoteSettings(""); err == nil {
			front, closeAll, err = a.handler(log, settings)
		}
	}
	if err != nil {
		return err
	}
	defer closeAll()
	// From here on a signal to stop lets the requests under way finish.
	stopping, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	listener, err := listen(at)
	if err != nil {
		return problem("cannot listen on %s: %v", at, err)
	}
	server := remote.NewServer(front)
	server.ErrorLog = slog.NewLogLogger(log.Handler(), slog.LevelWarn)
	log.Info("serving", "address", listener.Addr().String(), where)
	return serveUntil(stopping, server, listener, stopWithin, func() {
		stop() // a second signal ends it at once
		log.Info("stopping once the requests under way are answered")
		front.Close()
	})
}

// listen opens at for the kind of address it names and for no other: 0.0.0.0 is every IPv4
// address of this machine, and "tcp" would open every IPv6 address with it. A name is opened
// at the address it stands for.
func listen(at string) (net.Listener, error) {
	kind := "tcp"
	if host, _, err := net.SplitHostPort(at); err == nil {
		if address, err := netip.ParseAddr(host); err == nil {
			if kind = "tcp4"; !address.Is4() {
				kind = "tcp6"
			}
		}
	}
	return net.Listen(kind, at)
}

// front is what the HTTP server serves: one Handler, or the tenants'.
type front interface {
	http.Handler
	Close() // ends the open subscriptions
}

// remoteSettings are a remote server's, read and checked. Nothing has been opened for them.
type remoteSettings struct {
	config    remote.Config
	policy    *domain.ScopePolicy
	wired     *wiring
	inSlack   *slack.Settings
	onDevices *ciba.Settings
}

// remoteSettings reads the settings of one server: for one tenant, or one of several.
func (a *App) remoteSettings(tenant string) (*remoteSettings, error) {
	if err := a.settled(); err != nil {
		return nil, err
	}
	if err := a.withoutCedar(); err != nil {
		return nil, err
	}
	config, err := a.remoteConfig(tenant)
	if err != nil {
		return nil, err
	}
	policy, err := a.policy()
	if err != nil {
		return nil, err
	}
	if !policy.HasSubjects() {
		return nil, problem("no user in the scope file has a subject, so no token could be accepted")
	}
	inSlack, err := a.slackSettings()
	if err != nil {
		return nil, err
	}
	if inSlack != nil {
		if a.backendKind() == trackerKind {
			return nil, problem("Slack approvals are not for TICKET_MCP_BACKEND=tracker, whose proposals a person decides " +
				"in the tracker's own inbox")
		}
		operators := false
		for _, scope := range policy.Users {
			operators = operators || (scope.SlackUser != "" && scope.MayApprove)
		}
		if !operators {
			return nil, problem("Slack approvals are set up but no user in the scope file has both slack_user " +
				"and may_approve, so no press could be accepted")
		}
	}
	onDevices, err := a.pushSettings()
	if err != nil {
		return nil, err
	}
	if onDevices != nil {
		if a.backendKind() == trackerKind {
			return nil, problem("push approvals are not for TICKET_MCP_BACKEND=tracker, whose proposals a person decides " +
				"in the tracker's own inbox")
		}
		operators := false
		for _, scope := range policy.Users {
			operators = operators || scope.PushApprovals
		}
		if !operators {
			return nil, problem("push approvals are set up but no user in the scope file has push_approvals")
		}
		if onDevices.ClientID == config.ApprovalClientID {
			return nil, problem("push approvals need a client of their own, not the approval page's")
		}
	}
	var users []string // the ones a token can be for
	for name, scope := range policy.Users {
		if scope.Subject != "" {
			users = append(users, name)
		}
	}
	wired, err := a.wire(policy, users)
	if err != nil {
		return nil, err
	}
	return &remoteSettings{config, policy, wired, inSlack, onDevices}, nil
}

// handler is one remote server, from one set of settings: a server for one tenant, or one
// of several, each at its own path. closeAll is for when the last request has been answered.
func (a *App) handler(log *slog.Logger, s *remoteSettings) (handler *remote.Handler, closeAll func(), err error) {
	config := s.config
	type part struct {
		name  string
		close func()
	}
	var closing []part // each uses those before it, so they are closed from the last
	closeAll = func() {
		for _, part := range slices.Backward(closing) {
			part.close()
			log.Debug("closed", "part", part.name)
		}
	}
	refuse := func(err error) (*remote.Handler, func(), error) {
		closeAll()
		return nil, nil, err
	}
	closeService, err := a.open(s.wired)
	if err != nil {
		return refuse(err)
	}
	base := s.wired.config
	closing = append(closing, part{"ticketing and state", closeService})
	if s.wired.everyone != nil {
		config.BackendFor = s.wired.everyone.For
	}
	if s.inSlack != nil {
		// One client for both: what is posted to the channel, and what a press is answered.
		client := slack.NewClient(s.inSlack.BotToken, a.SlackTransport)
		notifier := slack.NewNotifier(client, s.inSlack.Channel, log)
		base.Notifier = notifier
		closing = append(closing, part{"Slack client", client.Close}, part{"Slack notices", notifier.Wait})
		config.Slack = &remote.Slack{Settings: *s.inSlack, Answers: client}
	}
	if s.onDevices != nil {
		client, err := a.pushClient(*s.onDevices, config)
		if err != nil {
			return refuse(err)
		}
		approvals := push.New(push.Config{
			Settings: *s.onDevices, Client: client, Policy: s.policy, State: base.State, Issuer: config.Issuer,
			Verify: config.IDTokens(s.onDevices.ClientID, base.Clock), Clock: base.Clock, Log: log,
		})
		base.Push = approvals
		// A push that nobody has answered by then approves nothing.
		closing = append(closing, part{"push client", client.Close}, part{"pushes", approvals.Close})
	}
	handler, err = remote.New(config, base, log, s.wired.longest)
	if err != nil {
		return refuse(err)
	}
	// What Slack was still being told when the last request was answered. Each call to it
	// ends within its own time limit.
	closing = append(closing, part{"Slack answers", handler.Finish})
	return handler, closeAll, nil
}

// pushClient asks the identity provider where pushes go. One that cannot be reached, or is
// in trouble itself, is asked again after a wait, as a ticketing system is.
func (a *App) pushClient(settings ciba.Settings, config remote.Config) (*ciba.Client, error) {
	for try := 0; ; try++ {
		client, err := ciba.NewClient(settings, config.Issuer, config.Resource(), a.PushTransport)
		switch {
		case err == nil:
			return client, nil
		case !ciba.IsTransient(err):
			return nil, problem("push approvals: %v", err)
		// One that took the whole time allowed to answer has been waited for already.
		case try == len(startupWaits) || strings.HasSuffix(err.Error(), "Timeout") || !a.pause(startupWaits[try]):
			return nil, siteError(fmt.Sprintf("push approvals: %v", err))
		}
	}
}

// serveUntil serves until stopping is done. Then it calls release, which ends what would
// never end by itself, and gives the requests under way no longer than within to be
// answered. Those that take longer are cut off, and it says so.
func serveUntil(stopping context.Context, server *http.Server, listener net.Listener, within time.Duration, release func()) error {
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(listener) }()
	select {
	case err := <-failed:
		return err
	case <-stopping.Done():
	}
	release()
	limit, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if err := server.Shutdown(limit); err != nil {
		_ = server.Close()
		<-failed
		return problem("stopped with requests still under way: %v", err)
	}
	if err := <-failed; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
