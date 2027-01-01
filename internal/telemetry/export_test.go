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

// WaitFirst shortens the first wait before a batch is sent again, for one test.
func WaitFirst(t *testing.T, wait time.Duration) {
	before := waitFirst
	waitFirst = wait
	t.Cleanup(func() { waitFirst = before })
}
