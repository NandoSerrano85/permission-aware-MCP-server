package httpcall_test

import (
	"encoding/json"
	"math"
	"os"
	"testing"

	"github.com/NandoSerrano85/permission-aware-MCP-server/internal/adapters/httpcall"
)

// What the Python server reads from the same header, at the same time.
func TestRetryAfterIsReadAsThePythonServerReadsIt(t *testing.T) {
	var file struct {
		ServiceNow struct {
			Now   float64 `json:"now"`
			Waits []struct {
				Header  string  `json:"header"`
				Seconds float64 `json:"seconds"`
			} `json:"retry_after"`
		} `json:"servicenow"`
	}
	data, err := os.ReadFile("../../../evals/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.ServiceNow.Waits) < 30 {
		t.Fatalf("%d vectors", len(file.ServiceNow.Waits))
	}
	for _, c := range file.ServiceNow.Waits {
		if got := httpcall.RetryAfter(c.Header, file.ServiceNow.Now); got != c.Seconds {
			t.Errorf("%q: %v s, Python %v s", c.Header, got, c.Seconds)
		}
	}
}

// What a file of JSON cannot hold.
func TestRetryAfterIsNeverBelowZeroOrNotANumber(t *testing.T) {
	for header, want := range map[string]float64{
		"inf": math.Inf(1), "-inf": 0, "Infinity": math.Inf(1), "1e999": math.Inf(1), "-1e999": 0, "1e-999": 0,
	} {
		if got := httpcall.RetryAfter(header, 0); got != want {
			t.Errorf("%q: %v", header, got)
		}
	}
}
