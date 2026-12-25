package samples

import (
	"bytes"
	"os"
	"testing"
)

func TestSamplesMatchThePythonServers(t *testing.T) {
	for name, embedded := range map[string][]byte{"tickets.json": Tickets, "scopes.toml": Scopes} {
		original, err := os.ReadFile("../../src/ticketmcp/samples/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(original, embedded) {
			t.Errorf("internal/samples/%s differs from src/ticketmcp/samples/%s", name, name)
		}
	}
}
