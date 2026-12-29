package config

import (
	"slices"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/platform"
)

// SessionWarningOf reads the two settings with Load's default and checks: what `port49 policy test --port49d-config` counts.
func TestSessionWarningOfReadsTheSettingsAlone(t *testing.T) {
	for body, want := range map[string]struct {
		within    time.Duration
		platforms []string
	}{
		"listen: \":49\"\n": {30 * time.Minute, nil},
		"session: {ceiling_warning_platforms: [juniper_junos]}\n": {30 * time.Minute, []string{"juniper_junos"}},
		"session: {ceiling_warning: 0s}\n":                        {0, nil},
		"session: {ceiling_warning: 24h}\n":                       {24 * time.Hour, nil},
	} {
		within, platforms, err := SessionWarningOf([]byte(body))
		if err != nil || within != want.within || !slices.Equal(platforms, want.platforms) {
			t.Errorf("%q: %s %q, %v", body, within, platforms, err)
		}
	}
	for _, bad := range []string{"session: {ceiling_warning: 25h}\n", "session: {ceiling_warning: -1m}\n",
		"session: {ceiling_warning_platforms: [Junos]}\n", "session: {ceiling_warnings: 1m}\n", "session: {}\n---\nsession: {}\n"} {
		if _, _, err := SessionWarningOf([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// `port49 policy test` takes the longest warning from platform.MaxCeilingWarning, so a config must not allow more.
func TestTheLongestSessionWarningIsTheConfigsLimit(t *testing.T) {
	for within, ok := range map[time.Duration]bool{platform.MaxCeilingWarning: true, platform.MaxCeilingWarning + time.Second: false} {
		if _, _, err := SessionWarningOf([]byte("session: {ceiling_warning: " + within.String() + "}\n")); (err == nil) != ok {
			t.Errorf("%s: %v", within, err)
		}
	}
}
