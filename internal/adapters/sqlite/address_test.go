package sqlite

import "testing"

func TestAPathIsNothingButAPathInTheAddress(t *testing.T) {
	for path, want := range map[string]string{
		"/var/state.sqlite":            "file:///var/state.sqlite",
		"/a b/x?mode=ro&y#z%41":        "file:///a%20b/x%3Fmode=ro&y%23z%2541",
		"C:/Users/a b/state.sqlite":    "file:///C:/Users/a%20b/state.sqlite",
		"//machine/share/state.sqlite": "file:////machine/share/state.sqlite",
	} {
		if got := address(path); got != want {
			t.Errorf("%s: %s", path, got)
		}
	}
}
