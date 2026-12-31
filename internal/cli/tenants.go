package cli

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/postgres"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/remote"
)

const (
	tenantVariable  = "TICKET_MCP_TENANT"
	tenantsVariable = "TICKET_MCP_TENANTS"
	// Connections each tenant's own pool may hold, so one busy tenant cannot take another's.
	tenantConnections = 5
)

// forTenant is this run of the command line for one tenant alone. A setting that each
// tenant has of its own is read from that tenant's, and from nowhere else; any other is the
// process's. Settings that would not keep the tenants apart are what settled returns: a
// command that needs none of them, such as mode, works without.
func (a *App) forTenant(name string) *App {
	environ := map[string]string{}
	if a.Environ != nil {
		for _, variable := range a.Environ() {
			if key, value, found := strings.Cut(variable, "="); found {
				environ[key] = value
			}
		}
	}
	values, err := domain.TenantEnvironment(environ, name)
	if err != nil {
		values, err = nil, cliError(err.Error())
	} else if values["TICKET_MCP_BACKEND"] == trackerKind {
		err = problem("tenant '%s' cannot have TICKET_MCP_BACKEND=%s: run a server for that alone", name, trackerKind)
	}
	its := *a
	its.tenant, its.unsettled = name, err
	its.LookupEnv = func(key string) (string, bool) {
		if slices.Contains(domain.PerTenant, key) {
			value, set := values[key]
			return value, set
		}
		return a.LookupEnv(key)
	}
	its.Getenv = func(key string) string {
		if slices.Contains(domain.PerTenant, key) {
			return values[key]
		}
		return a.Getenv(key)
	}
	return &its
}

// selected is this run for the tenant TICKET_MCP_TENANT names, if it names one.
func (a *App) selected() (*App, error) {
	name := a.Getenv(tenantVariable)
	if name == "" {
		return a, nil
	}
	if err := domain.CheckTenantName(name); err != nil {
		return nil, problem("%s: %v", tenantVariable, err)
	}
	return a.forTenant(name), nil
}

// settled refuses to go on with a tenant whose settings would not keep it apart.
func (a *App) settled() error { return a.unsettled }

// tenants is every tenant's server behind one front, each with its own settings, identity
// provider, ticketing system, rules and state.
func (a *App) tenants(log *slog.Logger) (_ *remote.Tenants, closeAll func(), err error) {
	if a.Getenv(tenantVariable) != "" {
		return nil, nil, problem("%s picks one tenant; unset it to serve %s", tenantVariable, tenantsVariable)
	}
	names, err := domain.TenantNames(a.Getenv(tenantsVariable))
	if err != nil {
		return nil, nil, problem("%s: %v", tenantsVariable, err)
	}
	if a.Getenv("TICKET_MCP_STATE_URL") == "" {
		return nil, nil, errTenantState
	}
	// Every tenant's settings are read first, so that a mistake in the last one is found
	// before anything is opened for the first.
	var apps []*App
	for _, name := range names {
		its := a.forTenant(name)
		if err := its.settled(); err != nil {
			return nil, nil, err
		}
		its.connections = tenantConnections
		apps = append(apps, its)
	}
	var (
		handlers []*remote.Handler
		closers  []func()
	)
	closeEvery := func() {
		// All at once: a push that was just answered may take a while to be written down.
		var closing sync.WaitGroup
		for _, closer := range closers {
			closing.Go(closer)
		}
		closing.Wait()
	}
	defer func() {
		if err != nil {
			closeEvery()
		}
	}()
	for _, its := range apps {
		handler, closer, err := its.handler(log.With("tenant", its.tenant), its.tenant)
		var site siteError
		switch {
		case errors.As(err, &site):
			// One tenant's ticketing system must not keep the others down.
			fmt.Fprintf(a.Stderr, "tenant %s is NOT being served: %v\n", its.tenant, err)
		case err != nil:
			return nil, nil, problem("tenant %s: %v", its.tenant, err)
		default:
			handlers, closers = append(handlers, handler), append(closers, closer)
		}
	}
	if handlers == nil {
		return nil, nil, problem("no tenant could be served")
	}
	front, err := remote.NewTenants(log, handlers...)
	return front, closeEvery, err
}

var errTenantState = problem("tenants need PostgreSQL state: set TICKET_MCP_STATE_URL")

// addTenant sets up a tenant in the PostgreSQL schema, as its owner.
func (a *App) addTenant(url string, p parsed) error {
	if _, granting := p.options["--grant-to"]; len(p.positional) != 2 || p.positional[1] == "" || granting {
		return problem("use: ticket-mcp state add-tenant NAME")
	}
	name := p.positional[1]
	added, err := postgres.AddTenant(url, name, a.stateSchema())
	if err != nil {
		return err
	}
	was := "was already there"
	if added {
		was = "added"
	}
	fmt.Fprintf(a.Stdout, "tenant %s %s in schema %s\n", name, was, a.stateSchema())
	return nil
}
