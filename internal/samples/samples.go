// Package samples holds the synthetic tickets and scope file, so that the server can be
// tried with nothing installed beside it. The scope file is a copy of config/scopes.toml,
// and a test fails if they differ.
package samples

import _ "embed"

//go:embed tickets.json
var Tickets []byte

//go:embed scopes.toml
var Scopes []byte
