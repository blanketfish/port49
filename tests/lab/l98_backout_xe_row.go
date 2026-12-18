package lab

import (
	"fmt"
	"strings"
)

// l98XBStepWord is a login's result in a few words: "in at level 15", "refused", "not measured".
func l98XBStepWord(s *l98Step) string {
	switch {
	case s == nil:
		return "not checked"
	case s.Result == "in" && s.Level > 0:
		return fmt.Sprintf("in at level %d", s.Level)
	case s.Result == "open":
		return "open at level 1, asked nothing"
	}
	return s.Result
}

// l98XBStopWords says, for one stop, what break-glass did over SSH and on the console in each state tried.
func l98XBStopWords(steps []l98Step, label string, states []string) (words string, locked []string) {
	var parts []string
	for _, state := range states {
		in := label + ", port49d " + map[string]string{"up": "up", "stopped": "stopped", "error": "answering ERROR"}[state] + ", "
		var ssh, con *l98Step
		for i := range steps {
			switch steps[i].Label {
			case in + "break-glass over SSH, login":
				ssh = &steps[i]
			case in + "console, break-glass":
				con = &steps[i]
			}
		}
		parts = append(parts, fmt.Sprintf("%s: SSH %s, console %s", state, l98XBStepWord(ssh), l98XBStepWord(con)))
		// Locked out is both refused, said by the router; a check that was not measured is not a refusal.
		if ssh != nil && con != nil && ssh.Result == "refused" && con.Result == "refused" {
			locked = append(locked, fmt.Sprintf("%s, port49d %s", label, state))
		}
	}
	return strings.Join(parts, "; "), locked
}

// l98XBRow is the text of the IOS XE whole back-out's own row (cell XB): observed, and never part of L98. A way in that was
// refused everywhere is the first sentence. Then how many lines were accepted, the first that were refused, what break-glass did
// at each stop, and what the config shows at the end.
func l98XBRow(o l98Obs, stops []l98Stop) (outcome, how, why string) {
	if o.Missing != "" {
		return l96NotMeasured, "", o.Missing
	}
	var accepted int
	var refused []string
	for _, l := range o.Lines {
		switch l.Verdict {
		case "accepted":
			accepted++
		case "refused":
			refused = append(refused, fmt.Sprintf("line %d (`%s`): %s", l.N, strings.TrimSpace(l.Text), oneLineWords(l.Said)))
		}
	}
	var lockedAt []string
	var stopRows []string
	for i, st := range stops {
		words, locked := l98XBStopWords(o.Steps, st.Label, l98XBStates(i))
		stopRows = append(stopRows, st.Label+": "+words)
		lockedAt = append(lockedAt, locked...)
	}
	var parts []string
	if len(lockedAt) > 0 {
		parts = append(parts, "LOCKED OUT: break-glass was refused over SSH and on the console "+strings.Join(lockedAt, "; ")+".")
	}
	head := fmt.Sprintf("A proposal (nobody has typed this back-out on a router in this order), observed here and not part of L98's result: %d of %d lines were accepted", accepted, o.Want)
	if len(refused) > 0 {
		head += "; refused: " + strings.Join(refused, "; ")
	}
	parts = append(parts, head+".")
	parts = append(parts, "After each block break-glass logged in again: "+strings.Join(stopRows, " | ")+".")
	switch {
	case !o.XBRead:
		parts = append(parts, "The config was not read back at the end.")
	case len(o.XBLeft) == 0:
		parts = append(parts, "At the end the config shows `aaa new-model` and the two `local` lists, and no other `aaa `, `tacacs `, `privilege ` or login/authorization line.")
	default:
		parts = append(parts, "At the end the config still shows: "+strings.Join(o.XBLeft, "; ")+".")
	}
	var end []string
	for _, s := range o.Steps {
		if strings.HasPrefix(s.Label, "at the end, ") {
			end = append(end, s.Label[len("at the end, "):]+": "+l98StepWords(s))
		}
	}
	if len(end) > 0 {
		parts = append(parts, "At the end, with the router in the inventory and port49d up: "+strings.Join(end, "; ")+".")
	}
	return "OBSERVED", strings.Join(parts, " "), ""
}
