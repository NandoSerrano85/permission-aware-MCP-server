package recorded

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// What a server that is gone answered cannot change. To take a case out, see README.md, and
// put the new checksum here in the same change.
func TestARecordingIsNotEdited(t *testing.T) {
	recordings := map[string]string{
		"http.json":     "30c4a8f0a7f0e5b11acca5830e2c3f03f2152dc60fb6c5c832cf9e50a4b19118",
		"refusals.json": "76e254a8e5d724ac6a2b0f87da49be13d10e43c632f7eb6d2a2d7fca9db4d563",
		"state.json":    "59c0f804f49dbd7a8ff3c2051b2455c1ec173f7034dbe1b391f3595c2b82bdf8",
		"stdio.json":    "7670e8ce7761efa6793860d4bd2ed0a89885e43dc143234aa64cbc31daa7eda4",
		"vectors.json":  "aff35a7e73823712d98b168e856bfb7f8544179806f9ab2887ed7c0f352694b6",
	}
	files, err := filepath.Glob("*.json")
	if err != nil || len(files) != len(recordings) {
		t.Errorf("%d recordings, %d checksums, %v", len(files), len(recordings), err)
	}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(data)) != recordings[name] {
			t.Errorf("%s was edited, or has no checksum here", name)
		}
	}
}
