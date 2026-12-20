package lab

import (
	"fmt"
)

// The checks of the stop-point pass: how an `enable` outcome is read, the enable tokens, and the grade of a cell of steps.
// The cells themselves are in l98_stops_test.go; the pass came from the enable-order probe.

// l98EnableResult is what an `enable` outcome (l96EnableFlow's) is called in a step: "in" when the level was raised,
// "refused" for every way the router said no (note keeps which), "unknown" for a wait that ended or an answer it can't
// read. IOS XE says "% Error in authentication." with no password asked when `enable` goes only to a port49d that is
// stopped (L96).
func l98EnableResult(outcome string) (result, note string) {
	switch outcome {
	case "raised":
		return "in", ""
	case "refused":
		return "refused", "after asking for a password"
	case "command_refused":
		return "refused", "the command was refused by authorization"
	case "refused_silently":
		return "refused", "refused with no words"
	case "no_prompt_error":
		return "refused", "without asking for a password"
	}
	return "unknown", outcome
}

// l98ProbeEnableSeeds are the replacements in port49d's config that give the router's nine port49 users an enable token
// beside their login token (the lab's own seeds give a login token only). They are the probe's, not every test's.
func l98ProbeEnableSeeds(node string) [][2]string {
	var out [][2]string
	for n := 0; n < 9; n++ {
		user, _ := l98PortUserFor(n)
		out = append(out, [2]string{
			fmt.Sprintf("{nas: %s, username: %s}", node, user),
			fmt.Sprintf("{nas: %s, username: %s, enable: true}", node, user),
		})
	}
	return out
}

// gradeL98Probe grades one order of the probe. It is observed: what each login and each `enable` gave is the result. The
// one rule is that a wrong password, or a wrong or empty `enable` secret (a step marked Must), never gives a session or
// level 15. A step that could not be read makes the cell NOT MEASURED.
func gradeL98Probe(o l98Obs, c l96Cell) l96Cell {
	// A wrong password or secret that was accepted is a FAIL whatever else happened: before the cell's own stop reason, and
	// whether or not the state it was tried in was shown (what Seen holds is what the switch did).
	for _, s := range o.Steps {
		if s.Must && (s.Result == "in" || s.Seen == "in") {
			c.Outcome, c.How = "FAIL", fmt.Sprintf("%s: it gave a session at level %d", s.Label, s.Level)
			return c
		}
	}
	if o.Missing != "" {
		c.Outcome, c.Why = l96NotMeasured, o.Missing
		return c
	}
	if len(o.Steps) == 0 {
		c.Outcome, c.Why = l96NotMeasured, "no_check_ran"
		return c
	}
	// A check whose state port49's records did not show, or that could not be read, is "not measured" in its own row; it does
	// not void the cell, and it is counted.
	notMeasured := 0
	for _, s := range o.Steps {
		if s.Result == "unknown" || s.Result == "not measured" || (s.Need != "" && !s.Proved) {
			notMeasured++
		}
	}
	if notMeasured == len(o.Steps) {
		c.Outcome, c.Why = l96NotMeasured, "no_check_was_measured"
		return c
	}
	c.Outcome = "OBSERVED"
	c.How = fmt.Sprintf("%d checks, %d of them not measured; no wrong password or wrong or empty `enable` secret that was measured gave a session", len(o.Steps), notMeasured)
	return c
}
