//go:build with_gvisor

package capture

import "testing"

func TestLogLevels(t *testing.T) {
	for value, want := range map[string]int32{"Off": 0, "Errors": 1, "Debug\n": 2, "": 1, "invalid": 1} {
		if got := parseLevel(value); got != want {
			t.Fatalf("level %q: got %d, want %d", value, got, want)
		}
	}
}
