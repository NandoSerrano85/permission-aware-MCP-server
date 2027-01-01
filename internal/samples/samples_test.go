package samples

import (
	"bytes"
	"os"
	"testing"
)

// The server uses the one in a checkout and the other outside it.
func TestTheSampleScopeFileIsTheRepositorys(t *testing.T) {
	original, err := os.ReadFile("../../config/scopes.toml")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, Scopes) {
		t.Error("internal/samples/scopes.toml differs from config/scopes.toml")
	}
}
