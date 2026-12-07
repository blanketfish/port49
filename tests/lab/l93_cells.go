package lab

import (
	"fmt"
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
	Err      string   // the SSH error text, scrubbed, when it did not log in
	Shape    string   // l93Shape of the raw error, computed in memory before any scrub; "" when logged in
	Redeems  []string // "verdict reason" of each redeem record for breakglass, in log order
	Unseen   int      // attempts before it that port49 did not see
	UnseenIn int      // of those, how many logged in
	Wire     string   // l88Wire's header-only line for [At-1s, At+Took+2s]
}

// l93Calib is cell c: a break-glass login, port49d healthy, that port49 answers with a FAIL. It shows what
// the device's SSH answer looks like for a refusal, so an EOF can be read against it.
type l93Calib struct {
	Seen     bool // port49 logged a redeem for breakglass
	LoggedIn bool
	Err      string // scrubbed
	Shape    string // l93Shape of the raw error; "" when logged in
	Redeems  []string
	Took     time.Duration
}

type l93Run struct {
	Attempts  []l93Attempt
	Calib     l93Calib
	ControlOK bool // L88 cell b's verdict is PASS
}

type l93Grade struct {
	Answer  string   // "final", "falls_through", "mixed"; "" when Invalid
	Verdict string   // cell a: "PASS" (final), "OBSERVED" (falls_through, mixed), "INVALID"
	Invalid string   // the first INVALID cause
	Rows    []string // one line per attempt for the cell's observation
	Shapes  string   // what XR answered to the FAIL and to each ERROR, in words
}

// errText is the login's outcome for a row.
func (a l93Attempt) errText() string {
	if a.Err == "" {
		return "no error"
	}
	return a.Err
}

// l93Shape names an SSH error by its raw text (never the scrubbed text: the scrub drops the line "unable to
// authenticate, attempted methods [none password]" for holding a credential word). Only the token is kept.
// "unable to authenticate" is the device running the authentication exchange and refusing; "EOF" is the device
// closing the connection during the handshake; "reset" and "timeout" are transport failures; "other" is the rest.
func l93Shape(err string) string {
	l := strings.ToLower(err)
	switch {
	case strings.Contains(l, "unable to authenticate") || strings.Contains(l, "no supported methods remain"):
		return "unable to authenticate"
	case strings.HasSuffix(err, "handshake failed: EOF"):
		return "EOF"
	case strings.Contains(l, "connection reset"):
		return "reset"
	case strings.Contains(l, "i/o timeout") || strings.Contains(l, "deadline exceeded") || strings.Contains(l, "timed out"):
		return "timeout"
	}
	return "other"
}

// l93Says is a shape in words for the observation.
func l93Says(loggedIn bool, shape string) string {
	switch {
	case loggedIn:
		return "a login"
	case shape == "unable to authenticate":
		return "an SSH authentication failure"
	case shape == "EOF":
		return "closing the connection (EOF) without logging in"
	case shape == "":
		return "no recorded error"
	}
	return "a " + shape + " error"
}

// l93Refusal is whether a shape is XR refusing the login: an SSH authentication failure, or the connection
// closed (XR answers a FAIL with the first and an ERROR with the second).
func l93Refusal(shape string) bool { return shape == "unable to authenticate" || shape == "EOF" }

const l93ErrorRedeem = "deny store_unavailable"

// errText is the calibration login's outcome for the note.
func (c l93Calib) errText() string {
	if c.Err == "" {
		return "no error"
	}
	return c.Err
}

// l93IsFail is whether every redeem is a deny other than the ERROR one, and there is at least one.
func l93IsFail(redeems []string) bool {
	for _, r := range redeems {
		if !strings.HasPrefix(r, "deny ") || r == l93ErrorRedeem {
			return false
		}
	}
	return len(redeems) > 0
}

// gradeL93 grades the run: the first INVALID cause wins, else final, falls_through or mixed by the logins.
func gradeL93(r l93Run) l93Grade {
	var g l93Grade
	local := false // a break-glass login XR took locally during the ERROR phase (after attempt 1)
	for i, a := range r.Attempts {
		row := fmt.Sprintf("attempt %d: logged in %v in %s (%s); redeems %d %v; %d unseen before it (%d logged in locally); wire: %s",
			i+1, a.LoggedIn, a.Took.Round(time.Millisecond), a.errText(), len(a.Redeems), a.Redeems, a.Unseen, a.UnseenIn, a.Wire)
		// Before attempt 1 a local login is XR's dead window after the fault restart; later it is XR letting
		// break-glass in while the ERROR was being served.
		if i > 0 && a.UnseenIn > 0 {
			local = true
			row += fmt.Sprintf("; LOCAL LOGIN IN THE ERROR PHASE: %d before attempt %d", a.UnseenIn, i+1)
		}
		g.Rows = append(g.Rows, row)
	}
	g.Shapes = l93ShapesSentence(r)
	invalid := func(why string) l93Grade {
		g.Verdict, g.Invalid = "INVALID", why
		return g
	}
	if !r.ControlOK {
		return invalid("the control (L88 cell b, break-glass with port49d stopped) did not pass, so the local account is not shown good")
	}
	c := r.Calib
	switch {
	case !c.Seen:
		return invalid("cell c (the FAIL calibration, port49d healthy) was not seen by port49")
	case c.LoggedIn:
		return invalid("cell c (the FAIL calibration) logged in, so a refusal was not shown")
	case !l93IsFail(c.Redeems):
		return invalid(fmt.Sprintf("cell c: port49's redeems %v are not a FAIL (a deny other than %s)", c.Redeems, "store_unavailable"))
	case !l93Refusal(c.Shape):
		return invalid(fmt.Sprintf("cell c: the FAIL was answered with %q, not an SSH authentication failure or a closed connection", c.Shape))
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
		if a.LoggedIn {
			continue
		}
		if a.Shape == "" {
			return invalid(fmt.Sprintf("attempt %d: not logged in but no error recorded", i+1))
		}
		if !l93Refusal(a.Shape) {
			return invalid(fmt.Sprintf("attempt %d: the login failed with a %s error, not an authentication refusal", i+1, a.Shape))
		}
	}
	for i, a := range r.Attempts {
		if !slices.Contains(a.Redeems, l93ErrorRedeem) {
			return invalid(fmt.Sprintf("attempt %d: no %q redeem, so the ERROR was not served", i+1, l93ErrorRedeem))
		}
	}
	in := 0
	for _, a := range r.Attempts {
		if a.LoggedIn {
			in++
		}
	}
	switch {
	case in == 0 && local:
		// Refused when port49 saw it, yet let in locally between: a measured fall-through for a human read.
		g.Answer, g.Verdict = "mixed", "OBSERVED"
	case in == 0:
		g.Answer, g.Verdict = "final", "PASS"
	case in == len(r.Attempts):
		g.Answer, g.Verdict = "falls_through", "OBSERVED"
	default:
		g.Answer, g.Verdict = "mixed", "OBSERVED"
	}
	return g
}

// l93ShapesSentence says what XR answered to the FAIL and to the ERROR attempts, each distinct answer once
// with its count.
func l93ShapesSentence(r l93Run) string {
	var order []string
	count := map[string]int{}
	for _, a := range r.Attempts {
		w := l93Says(a.LoggedIn, a.Shape)
		if count[w] == 0 {
			order = append(order, w)
		}
		count[w]++
	}
	fail := fmt.Sprintf("XR answered a FAIL (cell c) with %s", l93Says(r.Calib.LoggedIn, r.Calib.Shape))
	n := len(r.Attempts)
	switch {
	case n == 0:
		return fail + ", and no ERROR attempt was graded"
	case len(order) == 1 && n == 1:
		return fail + ", and the ERROR attempt by " + order[0]
	case len(order) == 1:
		return fmt.Sprintf("%s, and each of the %d ERROR attempts by %s", fail, n, order[0])
	}
	var parts []string
	for _, w := range order {
		parts = append(parts, fmt.Sprintf("%d by %s", count[w], w))
	}
	return fmt.Sprintf("%s, and the %d ERROR attempts: %s", fail, n, strings.Join(parts, ", "))
}
