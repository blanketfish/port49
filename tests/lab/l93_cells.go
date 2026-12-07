package lab

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	l93Attempts   = 3               // graded break-glass attempts under the ERROR
	l93SeenWithin = 5 * time.Minute // loginUntilSeen's limit per attempt (XR's dead window, L88 a, e, f)
)

// l93Attempt is one break-glass login port49 saw while the fault switch answered ERROR.
type l93Attempt struct {
	At       time.Time
	Took     time.Duration
	LoggedIn bool
	Err      string         // the SSH error text when it did not log in
	Redeems  []string       // "verdict reason" of each redeem record for breakglass, in log order
	Unseen   int            // attempts before it that port49 did not see
	UnseenIn int            // of those, how many logged in
	Wire     string         // l88Wire's header-only line for [At-1s, At+Took+2s]
	Debug    []string       // l93DebugWindow over the same window
	Marks    map[string]int // l95Marks over the same window
}

type l93Run struct {
	Attempts  []l93Attempt
	ControlOK bool // L88 cell b's verdict is PASS
}

type l93Grade struct {
	Answer  string   // "final", "falls_through", "mixed"; "" when Invalid
	Verdict string   // cell a: "PASS" (final), "OBSERVED" (falls_through, mixed), "INVALID"
	Invalid string   // the first INVALID cause, in the plan's order
	Rows    []string // one line per attempt for the cell's observation
}

// errText is the login's outcome for a row.
func (a l93Attempt) errText() string {
	if a.Err == "" {
		return "no error"
	}
	return a.Err
}

// l93AuthRefusal is whether an SSH error is the device's refusal after the authentication exchange ran.
// "unable to authenticate" (isAuthRejection's wording) is one. XR may instead drop the connection during
// userauth, which x/crypto/ssh reports as "handshake failed: EOF": that counts only when the attempt's
// debug window holds XR's own authentication-failure line (the mark auth_failed). A reset or a timeout never does.
func l93AuthRefusal(err string, marks map[string]int) bool {
	if strings.Contains(err, "unable to authenticate") || strings.Contains(err, "no supported methods remain") {
		return true
	}
	return strings.HasSuffix(err, "handshake failed: EOF") && marks["auth_failed"] > 0
}

const l93ErrorRedeem = "deny store_unavailable"

// gradeL93 grades the run: the first INVALID cause wins, else final, falls_through or mixed by the logins.
func gradeL93(r l93Run) l93Grade {
	var g l93Grade
	for i, a := range r.Attempts {
		g.Rows = append(g.Rows, fmt.Sprintf("attempt %d: logged in %v in %s (%s); redeems %d %v; %d unseen before it (%d logged in locally); wire: %s; debug marks %v",
			i+1, a.LoggedIn, a.Took.Round(time.Millisecond), a.errText(), len(a.Redeems), a.Redeems, a.Unseen, a.UnseenIn, a.Wire, a.Marks))
	}
	invalid := func(why string) l93Grade {
		g.Verdict, g.Invalid = "INVALID", why
		return g
	}
	if !r.ControlOK {
		return invalid("the control (L88 cell b, break-glass with port49d stopped) did not pass, so the local account is not shown good")
	}
	if len(r.Attempts) < l93Attempts {
		return invalid(fmt.Sprintf("fewer than %d graded attempts (%d): port49 saw no attempt within %s", l93Attempts, len(r.Attempts), l93SeenWithin))
	}
	for i, a := range r.Attempts {
		for _, rd := range a.Redeems {
			if rd != l93ErrorRedeem {
				return invalid(fmt.Sprintf("attempt %d: redeem %q is not %q: the fault flapped or did not take", i+1, rd, l93ErrorRedeem))
			}
		}
	}
	for i, a := range r.Attempts {
		if !a.LoggedIn && a.Err == "" {
			return invalid(fmt.Sprintf("attempt %d: not logged in but no error recorded", i+1))
		}
		if !a.LoggedIn && !l93AuthRefusal(a.Err, a.Marks) {
			return invalid(fmt.Sprintf("attempt %d: the login failed with an error that is not an authentication refusal (%s)", i+1, a.Err))
		}
	}
	for i, a := range r.Attempts {
		if !slices.Contains(a.Redeems, l93ErrorRedeem) {
			return invalid(fmt.Sprintf("attempt %d: no %q redeem, so the ERROR was not served", i+1, l93ErrorRedeem))
		}
	}
	for i, a := range r.Attempts {
		if len(a.Debug) == 0 {
			return invalid(fmt.Sprintf("attempt %d: no device debug line in its window", i+1))
		}
	}
	in := 0
	for _, a := range r.Attempts {
		if a.LoggedIn {
			in++
		}
	}
	switch {
	case in == 0:
		g.Answer, g.Verdict = "final", "PASS"
	case in == len(r.Attempts):
		g.Answer, g.Verdict = "falls_through", "OBSERVED"
	default:
		g.Answer, g.Verdict = "mixed", "OBSERVED"
	}
	return g
}

var l93Secret = regexp.MustCompile(`(?i)password|token|secret|eyJ|payload`)

// l93DebugWindow is debug's distinct lines, in first-seen order, whose XR clock (l95LineAt with year) is in
// [from, to], without a line that matches (?i)password|token|secret|eyJ|payload or ddHexView.
func l93DebugWindow(debug string, from, to time.Time, year int) []string {
	var out []string
	for _, ln := range strings.Split(debug, "\n") {
		at, ok := l95LineAt(ln, year)
		if !ok || at.Before(from) || at.After(to) {
			continue
		}
		if l93Dropped(ln) || slices.Contains(out, ln) {
			continue
		}
		out = append(out, ln)
	}
	return out
}

// l93DebugSpan says what a debug read held: its line count, how many lines carry an XR clock, and the first
// and last clock, in UTC. It holds no line text, so it is safe for the note.
func l93DebugSpan(debug string, year int) string {
	lines := strings.Split(debug, "\n")
	n := 0
	var first, last time.Time
	for _, ln := range lines {
		at, ok := l95LineAt(ln, year)
		if !ok {
			continue
		}
		if n == 0 || at.Before(first) {
			first = at
		}
		if n == 0 || at.After(last) {
			last = at
		}
		n++
	}
	if debug == "" {
		lines = nil
	}
	if n == 0 {
		return fmt.Sprintf("%d lines, none with an XR clock", len(lines))
	}
	return fmt.Sprintf("%d lines, %d with a clock, first %s, last %s", len(lines), n, first.Format(time.RFC3339), last.Format(time.RFC3339))
}

// l93Dropped is whether a debug line may not reach the note: a credential word or a hex dump.
func l93Dropped(ln string) bool { return l93Secret.MatchString(ln) || ddHexView(ln) }

// l93RawInWindow is how many of debug's lines have an XR clock in [from, to], before any filter.
func l93RawInWindow(debug string, from, to time.Time, year int) int {
	n := 0
	for _, ln := range strings.Split(debug, "\n") {
		if at, ok := l95LineAt(ln, year); ok && !at.Before(from) && !at.After(to) {
			n++
		}
	}
	return n
}

const (
	l93AppendixBefore = 14 * time.Second
	l93AppendixAfter  = 10 * time.Second
	l93AppendixCap    = 200
)

// l93DebugAppendix is every debug line with an XR clock from l93AppendixBefore ahead of the first window to
// l93AppendixAfter after the last, past the same drops as l93DebugWindow (no de-duplication), at most
// l93AppendixCap lines, the first ones. It is a second view for when a window came back empty.
func l93DebugAppendix(debug string, windows [][2]time.Time, year int) []string {
	if len(windows) == 0 {
		return nil
	}
	from, to := windows[0][0], windows[0][1]
	for _, w := range windows {
		if w[0].Before(from) {
			from = w[0]
		}
		if w[1].After(to) {
			to = w[1]
		}
	}
	from, to = from.Add(-l93AppendixBefore), to.Add(l93AppendixAfter)
	var out []string
	for _, ln := range strings.Split(debug, "\n") {
		at, ok := l95LineAt(ln, year)
		if !ok || at.Before(from) || at.After(to) || l93Dropped(ln) {
			continue
		}
		if len(out) == l93AppendixCap {
			break
		}
		out = append(out, ln)
	}
	return out
}

// l93Out is one command's output the capture session returned while the cell ran.
type l93Out struct{ Cmd, Out string }

// l93KeepTee is the outputs the capture session returned during the cell (a keepalive's output holds the
// debug lines XR printed to the terminal meanwhile), through the same deviceDebugFilter scrub as Collect's
// text, in order, joined by newlines. A leak discards all of it (errDeviceDebugLeak). The raw text is not returned.
func l93KeepTee(f deviceDebugFilter, outs []l93Out) (deviceDebugKept, error) {
	var kept []string
	for _, o := range outs {
		k, err := f.KeepSource(ddWithoutEcho(o.Out, o.Cmd, false), false)
		if err != nil {
			return "", err
		}
		if k != "" {
			kept = append(kept, string(k))
		}
	}
	return deviceDebugKept(strings.Join(kept, "\n")), nil
}

// l93QuietTries is how many `show clock` tries wait for the terminal to go quiet before the log is read.
const l93QuietTries = 5

// l93Quiet is whether a command's output holds no debug line from the device: no tacacsd and no "debug" word.
func l93Quiet(out string) bool {
	l := strings.ToLower(out)
	return !strings.Contains(l, "tacacsd") && !strings.Contains(l, "debug")
}
