package lab

import (
	"fmt"
	"strings"
	"time"
)

// L40 (spec §15 L40): whether Junos re-authorizes an open session more than
// once with authorization-time-interval set. These are the pure parts of
// l40_test.go: the record reader and the grader. Headers and records only: no
// TACACS+ body is read.

const l40Wait = 20 * time.Minute

// l40Reauth is one authorize_session record for the held session: its ts and "verdict reason".
type l40Reauth struct {
	At     time.Time
	Answer string // e.g. "permit context_matched", "deny credential_revoked"
}

// l40Reauths are recs' authorize_session records whose session.username is user, in log order.
// A record whose ts does not parse is returned with a zero At (the grader calls that INVALID).
func l40Reauths(recs []map[string]any, user string) []l40Reauth {
	var out []l40Reauth
	for _, r := range recs {
		if r["event"] != "authorize_session" {
			continue
		}
		if s, _ := r["session"].(map[string]any); s == nil || s["username"] != user {
			continue
		}
		var re l40Reauth
		if ts, _ := r["ts"].(string); ts != "" {
			if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
				re.At = t
			}
		}
		verdict, _ := r["verdict"].(string)
		reason, _ := r["reason"].(string)
		re.Answer = verdict + " " + reason
		out = append(out, re)
	}
	return out
}

// l40Run is what the harness saw; it reads no TACACS+ body.
type l40Run struct {
	Login, Revoke  time.Time // Revoke zero: the revocation was not made
	Interval       time.Duration
	Reauths        []l40Reauth // from port49's records
	WireReqs       int         // AUTHOR seq 1 requests in the capture over the same span
	Ended, Dead    time.Time   // from awaitReauthorization, zero if neither
	ProbeFirstLine string      // the last `show version`'s first body line
	ProbeEnded     bool
	R3Wait         string // how R3's wait went when R2 came: one of the l40R3 constants
}

// How R3's wait went, for the R3 row.
const (
	l40R3Waited  = "waited"  // the whole wait ran and no R3 came, or R3 came
	l40R3Ended   = "ended"   // the session ended during the wait
	l40R3Died    = "died"    // the transport died during the wait
	l40R3Skipped = "skipped" // the session ended after R2, so no wait ran
)

// l40Grade is the note's verdict: Answer is "repeats" or "once" when measured, "" when Invalid.
type l40Grade struct {
	Answer  string
	Gaps    []time.Duration // login to R1, R1 to R2, R2 to R3, as many as came
	Invalid string          // why the run cannot close L40
	Failed  []string        // port49 not as the spec says (R1 not permit, R2 not deny credential_revoked)
	Rows    [][2]string     // the observation table's cells
}

const (
	l40Permit  = "permit"
	l40Revoked = "deny credential_revoked"
)

// gradeL40 grades a run. Failed lines are set before and apart from every
// INVALID cause, so that a denied or wrong outcome is never hidden by a
// missing record.
func gradeL40(r l40Run) l40Grade {
	var g l40Grade
	var invalid []string
	bad := func(format string, args ...any) { invalid = append(invalid, fmt.Sprintf(format, args...)) }
	row := func(k, v string) { g.Rows = append(g.Rows, [2]string{k, v}) }
	rs := r.Reauths
	wait := l40Wait.String()

	if len(rs) >= 1 && !strings.HasPrefix(rs[0].Answer, l40Permit) {
		g.Failed = append(g.Failed, fmt.Sprintf("R1 was %q, not a permit: the context should match", rs[0].Answer))
		bad("R1 was not permit (%s)", rs[0].Answer)
	}
	if len(rs) >= 2 && rs[1].Answer != l40Revoked {
		g.Failed = append(g.Failed, fmt.Sprintf("R2 after the revocation was %q, not %q", rs[1].Answer, l40Revoked))
	}
	for i, x := range rs {
		if x.At.IsZero() {
			bad("R%d has an unparsed timestamp", i+1)
		}
	}
	if len(rs) != r.WireReqs {
		bad("the records do not match the wire: %d authorize_session records, %d AUTHOR requests", len(rs), r.WireReqs)
	}

	// Gaps by index: gap i is reauth i's time from the one before it (the
	// login for the first); zero when either time is unknown.
	prev := r.Login
	for _, x := range rs {
		var gap time.Duration
		if !x.At.IsZero() && !prev.IsZero() {
			gap = x.At.Sub(prev).Round(time.Second)
		}
		g.Gaps = append(g.Gaps, gap)
		prev = x.At
	}

	if len(rs) == 0 {
		switch {
		case !r.Dead.IsZero():
			bad("the transport died before R1, %s after the login", r.Dead.Sub(r.Login).Round(time.Second))
		case !r.Ended.IsZero():
			bad("the session ended before R1, %s after the login", r.Ended.Sub(r.Login).Round(time.Second))
		case r.WireReqs > 0:
			bad("R1 has no record but the wire shows %d AUTHOR request(s): the records do not match the wire", r.WireReqs)
		default:
			bad("no R1 within %s of the login", wait)
		}
		row("R1", "none")
		g.Invalid = strings.Join(invalid, "; ")
		return g
	}

	r1 := rs[0]
	if g.Gaps[0] != 0 {
		row("R1", fmt.Sprintf("%s after the login (interval %s): %s", g.Gaps[0], r.Interval, r1.Answer))
	}
	switch {
	case r.Revoke.IsZero():
		bad("the revocation was not made")
	case !r1.At.IsZero() && r.Revoke.Before(r1.At):
		bad("the revocation came before R1")
	default:
		row("revocation", fmt.Sprintf("%s after R1", r.Revoke.Sub(r1.At).Round(time.Second)))
	}

	if len(rs) >= 2 {
		r2 := rs[1]
		if !r.Revoke.IsZero() && !r2.At.IsZero() && r2.At.Before(r.Revoke) {
			bad("R2 came before the revocation")
		}
		if g.Gaps[1] != 0 {
			row("R2", fmt.Sprintf("%s after R1: %s; the next typed command printed %s",
				g.Gaps[1], r2.Answer, l40Probe(r)))
		}
		if len(rs) >= 3 {
			if g.Gaps[2] != 0 {
				row("R3", fmt.Sprintf("%s after R2: %s", g.Gaps[2], rs[2].Answer))
			}
		} else {
			switch r.R3Wait {
			case l40R3Ended:
				row("R3", "none: the session ended during the wait")
			case l40R3Died:
				row("R3", "none: the transport died during the wait")
			case l40R3Skipped:
				row("R3", "none: the session ended after R2, so no wait ran")
			case l40R3Waited:
				row("R3", "none within 20m of R2")
			default:
				// R2 reached the wire after its wait ran out (during the end probe or the record wait).
				row("R3", "none: R2 came after its wait, so no R3 wait ran")
			}
		}
		if len(invalid) == 0 {
			g.Answer = "repeats"
		}
	} else {
		switch {
		case !r.Dead.IsZero():
			bad("the transport died before R2, %s after R1", r.Dead.Sub(r1.At).Round(time.Second))
		case !r.Ended.IsZero():
			bad("the session ended before R2, %s after R1", r.Ended.Sub(r1.At).Round(time.Second))
		case r.ProbeEnded || !strings.HasPrefix(r.ProbeFirstLine, "Hostname:"):
			bad("the final probe did not show the session open (ended %v, first line %q)", r.ProbeEnded, r.ProbeFirstLine)
		default:
			row("R2", fmt.Sprintf("none within %s of R1; the session was open at the end: `show version` printed %s",
				wait, l40Probe(r)))
			if len(invalid) == 0 {
				g.Answer = "once"
			}
		}
	}
	g.Invalid = strings.Join(invalid, "; ")
	if g.Invalid != "" {
		g.Answer = ""
	}
	return g
}

func l40Probe(r l40Run) string {
	if r.ProbeEnded {
		return "nothing: the device ended the session"
	}
	return fmt.Sprintf("first line %q", r.ProbeFirstLine)
}
