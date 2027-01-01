//go:build testserver

// Command testserver is the Go server as the eval runner needs it. A test build: never
// shipped, and left out of every build that does not ask for it with -tags testserver.
//
// It is ticket-mcp with three differences: it reads the time from the file
// TICKET_MCP_TEST_CLOCK_FILE names, which holds seconds since 1970, afresh on every use;
// its server starts for a user the scope file does not list, so that a case can show
// such a user is offered nothing and refused everything; and its sample ticketing system
// can hold other tickets, take its time, and write down what it was asked: see samples.go.
package main

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/cli"
)

const clockFile = "TICKET_MCP_TEST_CLOCK_FILE"

func main() {
	path := os.Getenv(clockFile)
	if path == "" {
		fmt.Fprintf(os.Stderr, "error: this test build needs %s\n", clockFile)
		os.Exit(2)
	}
	if slices.Contains(os.Args[1:], "--http") {
		fmt.Fprintln(os.Stderr, "error: remote mode has no movable clock")
		os.Exit(2)
	}
	app := cli.New()
	app.AnyUser = true
	app.Samples = sampleSystem
	app.Clock = func() float64 {
		text, err := os.ReadFile(path)
		if err == nil {
			var now float64
			if now, err = strconv.ParseFloat(strings.TrimSpace(string(text)), 64); err == nil {
				return now
			}
		}
		panic(fmt.Sprintf("cannot read the test clock: %v", err))
	}
	os.Exit(app.Run(os.Args[1:]))
}
