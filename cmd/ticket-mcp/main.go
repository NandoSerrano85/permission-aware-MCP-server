// Command ticket-mcp is a permission-aware MCP server for support tickets.
//
// Comments in this repository speak of the Python server: the first version of this one,
// whose source is at the tag python-final. Its clients, its state files and its audit logs
// outlive it, so hashes, messages and what counts as valid input are still what they were
// there, and where Go would do a thing differently the code says what Python did. Package
// recorded has the answers it gave.
package main

import (
	"os"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/cli"
)

func main() { os.Exit(cli.New().Run(os.Args[1:])) }
