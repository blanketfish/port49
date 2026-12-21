package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDecisionLogIsRead(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, yaml string
		local      []string
		until      time.Time
		refused    string
	}{
		{name: "no block", yaml: "{}"},
		{name: "an account", yaml: "decision_log: {local_usernames: [breakglass]}", local: []string{"breakglass"}},
		{name: "a quoted time", yaml: `decision_log: {show_unknown_usernames_until: "2026-12-20T14:00:00Z"}`, until: now.Add(2 * time.Hour)},
		{name: "a bare time with an offset", yaml: `decision_log: {show_unknown_usernames_until: 2026-12-20T14:00:00+01:00}`, until: now.Add(time.Hour)},
		{name: "a time in the past", yaml: `decision_log: {show_unknown_usernames_until: "2025-01-01T00:00:00Z"}`, until: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)},
		{name: "24 hours", yaml: `decision_log: {show_unknown_usernames_until: "2026-12-21T12:00:00Z"}`, until: now.Add(24 * time.Hour)},
		{name: "longer", yaml: `decision_log: {show_unknown_usernames_until: "2026-12-21T12:00:01Z"}`, refused: "more than 24 hours ahead"},
		{name: "no time", yaml: `decision_log: {show_unknown_usernames_until: tomorrow}`, refused: "Write it as 2026-12-20T13:00:00Z"},
		{name: "an empty account", yaml: `decision_log: {local_usernames: [admin, ""]}`, refused: "entry 2 is empty or has a space"},
		{name: "two accounts in one", yaml: `decision_log: {local_usernames: ["Summer 2026"]}`, refused: "entry 1 is empty or has a space"},
		{name: "a typo", yaml: `decision_log: {local_username: [x]}`, refused: "an unknown field"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, err := DecisionLogOf([]byte(c.yaml), now)
			if c.refused != "" {
				if err == nil || !strings.Contains(err.Error(), c.refused) || strings.Contains(err.Error(), "Summer") {
					t.Fatalf("%v, want %q", err, c.refused)
				}
				return
			}
			if err != nil || !slices.Equal(d.LocalUsernames, c.local) || !d.ShowUnknownUntil.Equal(c.until) {
				t.Fatalf("%+v, %v", d, err)
			}
		})
	}
}
