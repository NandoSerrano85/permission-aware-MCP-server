package cli

// A server that fronts the Zentik tracker: TICKET_MCP_BACKEND=tracker.
//
// Its settings are checked before anything is served, and a missing one stops the
// command. Nothing falls back to a default that would share state with a ticket server
// or reach a tracker over an open connection.

import (
	"context"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/zentik"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/approvalapi"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/ports"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/remote"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/service"
)

const trackerKind = "tracker"

// trackerSettings refuses a tracker server whose state or scope file was not named. The
// defaults are a ticket server's, and proposals must not sit among ticket changes.
func (a *App) trackerSettings() error {
	if a.Getenv("TICKET_MCP_STATE") == "" && a.Getenv("TICKET_MCP_STATE_URL") == "" {
		return problem("with TICKET_MCP_BACKEND=tracker, set TICKET_MCP_STATE or TICKET_MCP_STATE_URL: " +
			"proposals are kept apart from any ticket server's state")
	}
	if a.Getenv("TICKET_MCP_SCOPES") == "" {
		return problem("with TICKET_MCP_BACKEND=tracker, set TICKET_MCP_SCOPES to the scope file that lists the agents")
	}
	return nil
}

// tracker is the client for the tracker the settings name. The secret comes from a file
// (TICKET_MCP_TRACKER_SECRET_FILE) or, failing that, from TICKET_MCP_TRACKER_SECRET.
func (a *App) tracker() (ports.Tracker, error) {
	if err := a.trackerSettings(); err != nil {
		return nil, err
	}
	address := a.Getenv("TICKET_MCP_TRACKER_URL")
	if address == "" {
		return nil, problem("with TICKET_MCP_BACKEND=tracker, set TICKET_MCP_TRACKER_URL to the tracker's address")
	}
	secret := a.Getenv("TICKET_MCP_TRACKER_SECRET")
	if path := a.Getenv("TICKET_MCP_TRACKER_SECRET_FILE"); path != "" {
		if secret != "" {
			return nil, problem("set TICKET_MCP_TRACKER_SECRET_FILE or TICKET_MCP_TRACKER_SECRET, not both")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, problem("%s: cannot read the tracker's secret", path)
		}
		secret = strings.TrimSpace(string(data))
	}
	if secret == "" {
		return nil, problem("with TICKET_MCP_BACKEND=tracker, set TICKET_MCP_TRACKER_SECRET_FILE to a file " +
			"holding the secret the tracker knows this server by")
	}
	client, err := zentik.New(address, secret)
	if err != nil {
		return nil, problem("%v", err)
	}
	return client, nil
}

// approvals serves the API through which people decide what agents proposed. It shares
// the state store with the servers the agents talk to, and nothing else.
func (a *App) approvals(options map[string]string) error {
	a, err := a.selected()
	if err != nil {
		return err
	}
	if err := a.settled(); err != nil {
		return err
	}
	if a.backendKind() != trackerKind {
		return problem("approvals is for a tracker server: set TICKET_MCP_BACKEND=tracker")
	}
	if _, set := options["--port"]; !set {
		options["--port"] = "8001"
	}
	at, err := address(options)
	if err != nil {
		return err
	}
	tracker, err := a.tracker()
	if err != nil {
		return err
	}
	readOnly, err := a.readOnly()
	if err != nil {
		return err
	}
	state, err := a.openState()
	if err != nil {
		return err
	}
	defer func() { _ = state.Close() }()
	log := slog.New(slog.NewTextHandler(a.Stderr, nil))
	handler := approvalapi.New(&service.Desk{State: state, Tracker: tracker, Clock: a.Clock, ReadOnly: readOnly}, log)
	stopping, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	listener, err := net.Listen("tcp", at)
	if err != nil {
		return problem("cannot listen on %s: %v", at, err)
	}
	server := remote.NewServer(handler)
	server.ErrorLog = slog.NewLogLogger(log.Handler(), slog.LevelWarn)
	log.Info("serving approvals", "address", listener.Addr().String())
	return serveUntil(stopping, server, listener, stopWithin, stop)
}
