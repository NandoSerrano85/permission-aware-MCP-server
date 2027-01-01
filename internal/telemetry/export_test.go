package telemetry

import (
	"io"
	"log/slog"
	"time"
)

// SetUpWithin is SetUp with other times for the last spans and before the first new try.
func SetUpWithin(getenv func(string) string, console io.Writer, log *slog.Logger, flush, again time.Duration) (stop func(), err error) {
	return setUp(getenv, console, log, times{flush, again})
}

// Cause and About are for failures and times that a test cannot bring about.
var (
	Cause = cause
	About = about
)
