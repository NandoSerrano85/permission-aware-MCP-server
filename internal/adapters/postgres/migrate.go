package postgres

import (
	"context"
	"embed"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// SchemaVersion is the schema this server needs.
const SchemaVersion = 7

// A script that was released is not changed: a database that has run it would not run it
// again. What is to be different goes into a new one. A test fails if one was edited.
//
//go:embed sql/*.sql
var scripts embed.FS

// Applied in order; each is safe to apply again.
var migrations = []string{
	"001_initial.sql", "002_commit_outcome.sql", "003_rate_limits.sql", "004_approval_levels.sql",
	"005_audit_by_time.sql", "006_reviews.sql", "007_tenants.sql",
}

// script reads one script and fills in the names, which must be quoted already. SQL text
// never takes a value from a request.
func script(name string, names ...string) (string, error) {
	text, err := scripts.ReadFile("sql/" + name)
	return strings.NewReplacer(names...).Replace(string(text)), err
}

// Migrate creates or updates the schema, as its owner, and grants the server's role what it
// needs if grantTo is not "". It returns the schema's version. Safe to run more than once.
func Migrate(url, schema, grantTo string) (int, error) {
	if err := checkSchemaName(schema); err != nil {
		return 0, err
	}
	if err := migrate(url, schema, grantTo); err != nil {
		return 0, UnavailableError("migration failed: " + describe(err))
	}
	return SchemaVersion, nil
}

// AddTenant sets up a tenant in a migrated schema, as its owner: the head of its audit
// log. added is false if it was there already. It never touches a tenant that is.
func AddTenant(url, tenant, schema string) (added bool, err error) {
	if err := checkSchemaName(schema); err != nil {
		return false, err
	}
	if err := domain.CheckTenantName(tenant); err != nil {
		return false, UnavailableError(err.Error())
	}
	err = asOwner(url, func(t tx) error {
		if _, err := t.exec("SET LOCAL search_path TO " + pgx.Identifier{schema}.Sanitize()); err != nil {
			return err
		}
		if _, err := t.exec(setTenant, tenant); err != nil {
			return err
		}
		changed, err := t.exec("INSERT INTO audit_head (id, seq, entry_hash, tenant) "+
			"VALUES (1, 0, repeat('0', 64), $1) ON CONFLICT (tenant) DO NOTHING", tenant)
		added = changed == 1
		return err
	})
	if err != nil {
		return false, UnavailableError("cannot add the tenant: " + describe(err))
	}
	return added, nil
}

// asOwner runs work in one transaction on a connection of its own.
func asOwner(url string, work func(tx) error) error {
	ctx := context.Background()
	config, err := configure(url)
	if err != nil {
		return err
	}
	conn, err := pgx.ConnectConfig(ctx, config.ConnConfig)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	return pgx.BeginFunc(ctx, conn, func(begun pgx.Tx) error { return work(tx{begun}) })
}

func migrate(url, schema, grantTo string) error {
	return asOwner(url, func(t tx) error {
		quoted := pgx.Identifier{schema}.Sanitize()
		if _, err := t.exec("CREATE SCHEMA IF NOT EXISTS " + quoted); err != nil {
			return err
		}
		// Two migrations at once would race on CREATE TABLE IF NOT EXISTS. The Python server
		// takes the same lock.
		if _, err := t.exec("SELECT pg_advisory_xact_lock(hashtext('ticketmcp-migrate'))"); err != nil {
			return err
		}
		if _, err := t.exec(setTenant, domain.DefaultTenant); err != nil {
			return err
		}
		apply := func(name string, names ...string) error {
			text, err := script(name, names...)
			if err == nil {
				_, err = t.exec(text)
			}
			return err
		}
		for _, name := range migrations {
			if err := apply(name, "{schema}", quoted); err != nil {
				return err
			}
		}
		if grantTo == "" {
			return nil
		}
		return apply("roles.sql", "{schema}", quoted, "{role}", pgx.Identifier{grantTo}.Sanitize())
	})
}
