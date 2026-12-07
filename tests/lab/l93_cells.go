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
	Err      string   // the SSH error text when it did not log in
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
	Err      string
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
}

// errText is the login's outcome for a row.
func (a l93Attempt) errText() string {
	if a.Err == "" {
		return "no error"
	}
	return a.Err
}

// l93Shape names an SSH error: "unable to authenticate" (isAuthRejection's wording, the device ran the
// authentication exchange and refused), "EOF" (the device dropped the connection during the handshake,
// which XR may do for a refusal), or "other" (a reset, a timeout, anything else).
func l93Shape(err string) string {
	switch {
	case strings.Contains(err, "unable to authenticate") || strings.Contains(err, "no supported methods remain"):
		return "unable to authenticate"
	case strings.HasSuffix(err, "handshake failed: EOF"):
		return "EOF"
	}
	return "other"
}

const l93ErrorRedeem = "deny store_unavailable"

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
	for i, a := range r.Attempts {
		g.Rows = append(g.Rows, fmt.Sprintf("attempt %d: logged in %v in %s (%s); redeems %d %v; %d unseen before it (%d logged in locally); wire: %s",
			i+1, a.LoggedIn, a.Took.Round(time.Millisecond), a.errText(), len(a.Redeems), a.Redeems, a.Unseen, a.UnseenIn, a.Wire))
	}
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
		if a.Err == "" {
			return invalid(fmt.Sprintf("attempt %d: not logged in but no error recorded", i+1))
		}
		switch shape := l93Shape(a.Err); shape {
		case "unable to authenticate":
		case "EOF":
			// An EOF is a refusal only where the same answer came for a FAIL.
			if cs := l93Shape(c.Err); cs != shape {
				return invalid(fmt.Sprintf("attempt %d: the error is %s but cell c's FAIL showed %s, so the EOF is not shown to be a refusal", i+1, shape, cs))
			}
		default:
			return invalid(fmt.Sprintf("attempt %d: the login failed with an error that is not an authentication refusal (%s)", i+1, a.Err))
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
	case in == 0:
		g.Answer, g.Verdict = "final", "PASS"
	case in == len(r.Attempts):
		g.Answer, g.Verdict = "falls_through", "OBSERVED"
	default:
		g.Answer, g.Verdict = "mixed", "OBSERVED"
	}
	return g
}
