package main

import (
	"strings"
	"testing"
	"time"
)

// A login at a terminal ends with one line: who, until when in local time with a clear day, and for how long.
func TestTheSignedInLine(t *testing.T) {
	now := time.Date(2026, 12, 25, 20, 30, 0, 0, time.Local)
	for name, c := range map[string]struct {
		ends time.Time
		want string
	}{
		"tomorrow":       {time.Date(2026, 12, 26, 8, 49, 0, 0, time.Local), "Signed in as user:alice@corp.example.com until 08:49 tomorrow (12h 19m)"},
		"today":          {time.Date(2026, 12, 25, 23, 10, 0, 0, time.Local), "Signed in as user:alice@corp.example.com until 23:10 today (2h 40m)"},
		"a whole number": {time.Date(2026, 12, 26, 8, 30, 0, 0, time.Local), "Signed in as user:alice@corp.example.com until 08:30 tomorrow (12h)"},
		"days away":      {time.Date(2026, 12, 28, 9, 5, 0, 0, time.Local), "Signed in as user:alice@corp.example.com until 09:05 on Mon 28 Dec (2d 12h 35m)"},
		"past midnight":  {time.Date(2026, 12, 26, 0, 10, 0, 0, time.Local), "Signed in as user:alice@corp.example.com until 00:10 tomorrow (3h 40m)"},
	} {
		if got := signedInSummary(plainTerminal, "user:alice@corp.example.com", c.ends, now); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// Color changes no word; with no principal known the line still says what happened.
	got := signedInSummary(colorTerminal, "user:alice@corp.example.com", now.Add(time.Hour), now)
	if got != "\x1b[32m\x1b[1mSigned in\x1b[0m\x1b[0m as user:alice@corp.example.com until 21:30 today (1h)" {
		t.Errorf("%q", got)
	}
	if got := signedInSummary(plainTerminal, "", now.Add(time.Hour), now); got != "Signed in until 21:30 today (1h)" {
		t.Errorf("%q", got)
	}
}

// What a broker names is not trusted with the terminal: the closing line and the head of hwkey status escape it
// (review finding 7).
func TestTheClosingLineEscapesThePrincipal(t *testing.T) {
	now := time.Now()
	got := signedInSummary(plainTerminal, "user:a\x1b]0;x\x07\x1b[2J", now.Add(time.Hour), now)
	if strings.ContainsRune(got, 0x1b) || strings.ContainsRune(got, 7) {
		t.Errorf("a terminal is written %q", got)
	}
}

func TestTheHeadOfHwkeyStatusEscapesWhatTheTokenSays(t *testing.T) {
	got := strings.Join(humanReport(plainTerminal, allOK(), "9a", hwHead{Model: "YubiKey\x1b[2J", Roots: "from broker \x1b]0;x\x07"}), "\n")
	if strings.ContainsRune(got, 0x1b) || strings.ContainsRune(got, 7) {
		t.Errorf("a terminal is written %q", got)
	}
}
