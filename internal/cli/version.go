package cli

import (
	"fmt"
	"runtime"
	"runtime/debug"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/domain"
)

// commit is put here by the release, whose programs hold nothing else of the repository.
var commit string

// version is what to say in a report about this program: its version, the commit it was
// made from if that is known, and what it was made with and for.
func version() string {
	from := commit
	if info, ok := debug.ReadBuildInfo(); ok && from == "" {
		from = builtFrom(info)
	}
	return fmt.Sprintf("ticket-mcp %s (%s, %s, %s/%s)", domain.Version, from, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

// builtFrom is the commit, for a program built in a checkout, or else what `go install`
// fetched.
func builtFrom(info *debug.BuildInfo) string {
	revision, changed := "", ""
	for _, s := range info.Settings {
		switch {
		case s.Key == "vcs.revision":
			revision = s.Value
		case s.Key == "vcs.modified" && s.Value == "true":
			changed = "+changes"
		}
	}
	if revision != "" {
		return revision + changed
	}
	if info.Main.Version != "" {
		return info.Main.Version
	}
	return "commit unknown"
}
