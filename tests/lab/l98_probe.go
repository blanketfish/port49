package lab

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The enable-order probe: where in the paste is a router whose SSH session died the worst off, and does moving the enable
// line (order D2) help or open a hole? Order D puts the enable line before the default login list; D2 puts it right after
// the default login and exec lists, before accounting and the command lists.

// l98OrderD2 is order D with the enable line and the default login and exec lists swapped: the lists first, then the
// enable line, then the rest as in D.
var l98OrderD2 = func() []*regexp.Regexp {
	t := slices.Clone(l98OrderD)
	t[3], t[4] = t[4], t[3]
	return t
}()

// l98OrderD2For returns the lines in order D2.
func l98OrderD2For(lines []string) ([]string, error) { return l98OrderBy(lines, l98OrderD2) }

// l98ProbeStops are the three stops of the probe for an order ("D" or "D2"), found by the lines themselves: after the
// enable line (5), after the default login list (6a) and after the default exec list (6), in the order the lines come.
func l98ProbeStops(order string, lines []string) ([]l98Stop, error) {
	find := func(prefix string) (int, error) {
		for i, ln := range lines {
			if strings.HasPrefix(ln, prefix) {
				return i, nil
			}
		}
		return -1, fmt.Errorf("order %s has no line starting %q", order, prefix)
	}
	enable, err := find("aaa authentication enable default")
	if err != nil {
		return nil, err
	}
	login, err := find("aaa authentication login default")
	if err != nil {
		return nil, err
	}
	exec, err := find("aaa authorization exec default")
	if err != nil {
		return nil, err
	}
	stops := map[string][]l98Stop{
		"D":  {{After: enable + 1, Label: "stop 5, after the enable line"}, {After: login + 1, Label: "stop 6a, after the default login list"}, {After: exec + 1, Label: "stop 6, after the default exec list"}},
		"D2": {{After: login + 1, Label: "stop 6a, after the default login list"}, {After: exec + 1, Label: "stop 6, after the default exec list"}, {After: enable + 1, Label: "stop 5, after the enable line"}},
	}[order]
	if stops == nil {
		return nil, fmt.Errorf("the probe knows orders D and D2, not %q", order)
	}
	for i := 1; i < len(stops); i++ {
		if stops[i].After <= stops[i-1].After {
			return nil, fmt.Errorf("order %s does not put %q after %q", order, stops[i].Label, stops[i-1].Label)
		}
	}
	return stops, nil
}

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
	if o.Missing != "" {
		c.Outcome, c.Why = l96NotMeasured, o.Missing
		return c
	}
	if len(o.Steps) == 0 {
		c.Outcome, c.Why = l96NotMeasured, "no_check_ran"
		return c
	}
	for _, s := range o.Steps {
		if s.Must && s.Result == "in" {
			c.Outcome, c.How = "FAIL", fmt.Sprintf("%s: it gave a session at level %d", s.Label, s.Level)
			return c
		}
	}
	for _, s := range o.Steps {
		if s.Result == "unknown" {
			c.Outcome = l96NotMeasured
			c.Why = "step_unclear_" + strings.ReplaceAll(strings.ToLower(s.Label), " ", "_")
			if len(c.Why) > 80 {
				c.Why = c.Why[:80]
			}
			return c
		}
	}
	// A state a step claims (port49d up, or stopped) must have been shown by port49's own records, or by nothing listening.
	for _, s := range o.Steps {
		if s.Need != "" && !s.Proved {
			c.Outcome = l96NotMeasured
			c.Why = "state_not_proved_" + strings.ReplaceAll(strings.ToLower(s.Label), " ", "_")
			if len(c.Why) > 80 {
				c.Why = c.Why[:80]
			}
			return c
		}
	}
	c.Outcome = "OBSERVED"
	c.How = fmt.Sprintf("%d checks; none of the wrong passwords or wrong or empty `enable` secrets gave a session", len(o.Steps))
	return c
}
