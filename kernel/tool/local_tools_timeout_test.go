package tool

import (
	"strings"
	"testing"
	"time"
)

func TestNormalizeBashTimeoutAndIsolatedDescription(t *testing.T) {
	cases := []struct {
		raw  int
		want time.Duration
	}{
		{0, 120 * time.Second},
		{-5, 120 * time.Second},
		{1, 1 * time.Second},
		{20, 20 * time.Second},
		{30, 30 * time.Second},
		{600, 600 * time.Second},
		{601, 1 * time.Second}, // sub-second ms clamped to 1s floor
		{5000, 5 * time.Second},
		{120000, 120 * time.Second},
		{900000, 600 * time.Second},
	}
	for _, tc := range cases {
		if got := normalizeBashTimeout(tc.raw, 120000); got != tc.want {
			t.Errorf("normalizeBashTimeout(%d) = %s, want %s", tc.raw, got, tc.want)
		}
	}

	isoDesc := BashDescription(true)
	if !strings.Contains(isoDesc, "do not set run_in_background=true") {
		t.Fatalf("expected isolated Bash description to warn against run_in_background, got %q", isoDesc)
	}
	if !strings.Contains(isoDesc, "milliseconds") {
		t.Fatalf("expected Bash description to document timeout unit, got %q", isoDesc)
	}
}
