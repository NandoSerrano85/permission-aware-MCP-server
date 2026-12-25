// Command ticket-mcp is a permission-aware MCP server for support tickets.
package main

import (
	"os"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/cli"
)

func main() { os.Exit(cli.New().Run(os.Args[1:])) }
