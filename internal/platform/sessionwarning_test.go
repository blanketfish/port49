package platform

import (
	"testing"
	"time"
)

// The length is what `port49 policy test` adds to a login reply, and the docs give 52 as the most.
func TestTheSessionWarningsLength(t *testing.T) {
	for left, want := range map[time.Duration]int{30 * time.Minute: 50, 99*time.Minute + time.Second: 51, 100 * time.Minute: 51,
		1000 * time.Minute: 52, 24 * time.Hour: 52} {
		if got := len(SessionWarning(left)); got != want {
			t.Errorf("%s: %d bytes, want %d", left, got, want)
		}
	}
}
