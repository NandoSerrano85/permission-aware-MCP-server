package sqlite

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAPathWithoutItsDriveIsWhereWindowsHasIt(t *testing.T) {
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	drive := filepath.VolumeName(here)
	for path, want := range map[string]string{
		`\data\state.sqlite`:    drive + `\data\state.sqlite`,
		`/data/state.sqlite`:    drive + `\data\state.sqlite`,
		drive + `state.sqlite`:  here + `\state.sqlite`,
		`state\state.sqlite`:    here + `\state\state.sqlite`,
		drive + `\state.sqlite`: drive + `\state.sqlite`,
	} {
		if got, err := absolute(path); err != nil || got != want {
			t.Errorf("%s: %s (%v), not %s", path, got, err, want)
		}
	}
}
