package supervisor

import (
	"testing"
	"time"
)

func TestComputeRetryBackoff(t *testing.T) {
	base := 15 * time.Second
	maxWait := 120 * time.Second

	cases := []struct {
		attempt int
		want    time.Duration
	}{
		{attempt: 0, want: 15 * time.Second},
		{attempt: 1, want: 15 * time.Second},
		{attempt: 2, want: 30 * time.Second},
		{attempt: 5, want: 120 * time.Second},
		{attempt: 10, want: 120 * time.Second},
	}

	for _, tc := range cases {
		got := computeRetryBackoff(base, maxWait, tc.attempt)
		if got != tc.want {
			t.Fatalf("attempt=%d: want %v, got %v", tc.attempt, tc.want, got)
		}
	}
}
