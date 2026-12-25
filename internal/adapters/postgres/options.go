package postgres

import (
	"slices"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Options of a connection URL that libpq, and so the Python server, takes and this driver
// does not. It would pass them to the database, which refuses them without saying much.
// Each comes with what to do instead. None is quietly dropped: some are there for safety.
var unknownOptions = map[string]string{
	"fallback_application_name": "use application_name",
	"hostaddr":                  "put the address in host",
	"keepalives":                keptAlive,
	"keepalives_count":          keptAlive,
	"keepalives_idle":           keptAlive,
	"keepalives_interval":       keptAlive,
	"load_balance_hosts":        "remove it: hosts are tried in the order given",
	"ssl_max_protocol_version":  "remove it: the newest version both sides have is used",
	"ssl_min_protocol_version":  "remove it: TLS 1.2 is the oldest used",
	"sslcompression":            "remove it: TLS compression is never used",
	"tcp_user_timeout":          keptAlive,

	"gssdelegation": noEquivalent, "gssencmode": noEquivalent, "gsslib": noEquivalent,
	"requirepeer": noEquivalent, "requiressl": "use sslmode=require", "scram_client_key": noEquivalent,
	"scram_server_key": noEquivalent, "sslcrl": noEquivalent, "sslcrldir": noEquivalent,
	"sslkeylogfile": noEquivalent,
}

const (
	keptAlive    = "remove it: connections are kept alive without it"
	noEquivalent = "this server has no equivalent; the Python server does"
)

// optionError names options this server does not have. Names only: a value may be secret.
type optionError []string

func (e optionError) Error() string {
	said := make([]string, len(e))
	for i, name := range e {
		said[i] = name + " (" + unknownOptions[name] + ")"
	}
	return "the connection URL has options this server does not take: " + strings.Join(said, ", ")
}

// configure reads a connection URL, for the server and for a migration.
func configure(url string) (*pgxpool.Config, error) {
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	var unknown optionError
	for name := range config.ConnConfig.RuntimeParams {
		if unknownOptions[name] != "" {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return nil, unknown
	}
	if config.ConnConfig.ConnectTimeout == 0 {
		config.ConnConfig.ConnectTimeout = Wait
	}
	// The driver sends and reads UTF-8, whatever the database's own default is.
	config.ConnConfig.RuntimeParams["client_encoding"] = "UTF8"
	return config, nil
}
