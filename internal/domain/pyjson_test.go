package domain

import "testing"

func TestLoneSurrogatesAreFound(t *testing.T) {
	for raw, lone := range map[string]bool{
		`"\ud800"`:       true,
		`"\udc00"`:       true,
		`"a\ud800b"`:     true,
		`"\ud800\u0041"`: true,
		`"\ud83d\ude00"`: false,
		`"\\ud800"`:      false, // an escaped backslash, then plain text
		`"\\\ud800"`:     true,
		`"\n\t\u00e9"`:   false,
		`{"a\udfff":1}`:  true,
	} {
		if LoneSurrogate([]byte(raw)) != lone {
			t.Errorf("%s: %v", raw, !lone)
		}
	}
}

// The values are Python's repr of each.
func TestFloatsAreWrittenAsPythonWritesThem(t *testing.T) {
	for value, want := range map[float64]string{
		0: "0.0", 1000000: "1000000.0", 1735000000.123456: "1735000000.123456", 0.1: "0.1",
		1e16: "1e+16", 1e15: "1000000000000000.0", 1e-07: "1e-07", 0.0001: "0.0001",
		1e-05: "1e-05", 1.5e300: "1.5e+300", -2.5: "-2.5", 9007199254740992: "9007199254740992.0",
	} {
		if got := Float(value); got != want {
			t.Errorf("%g: %s, want %s", value, got, want)
		}
	}
}
