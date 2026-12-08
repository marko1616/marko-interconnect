//go:build with_gvisor

package capture

import "testing"

func TestLogLevels(t *testing.T) {
	for value, want := range map[string]int32{"Off": 0, "Errors": 2, "Debug\n": 5, "": 4, "invalid": 4, "TRACE": 6, "WARN": 3} {
		if got := parseLevel(value); got != want {
			t.Fatalf("level %q: got %d, want %d", value, got, want)
		}
	}
}
