package checkpoints

import (
	"path/filepath"
	"testing"
)

func TestAPathIsNamedByItsLastPart(t *testing.T) {
	for path, want := range map[string]string{"a/b.json": "b.json", "b.json": "b.json", "d/.": "d", "d/": "d", "d//./": "d", "/": "",
		".": "", "": "", "./": "", "..": "..", "d/..": "..", "/d": "d", "a\x1b[2Jb\n": `a\x1b[2Jb\n`} {
		if got := FileName(path); got != want {
			t.Errorf("%q: %q, not %q", path, got, want)
		}
	}
	if own := filepath.Join("a", "b", "c.json"); FileName(own) != "c.json" { // as this system has it
		t.Errorf("%q: %q", own, FileName(own))
	}
}
