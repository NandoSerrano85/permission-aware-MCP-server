package telemetry

import (
	"testing"
	"time"
)

// FlushWithin shortens how long the last spans may take to be sent, for one test.
func FlushWithin(t *testing.T, limit time.Duration) {
	before := flushWithin
	flushWithin = limit
	t.Cleanup(func() { flushWithin = before })
}
