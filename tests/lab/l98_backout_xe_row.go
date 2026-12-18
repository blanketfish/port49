package lab

import (
	"fmt"
	"strings"
)

// l98XBStateWord is the label's name of a port49d state.
func l98XBStateWord(state string) string {
	return map[string]string{"up": "up", "stopped": "stopped", "error": "answering ERROR"}[state]
}

// l98XBHasStep says whether any step's label begins with prefix.
func l98XBHasStep(steps []l98Step, prefix string) bool {
	for _, s := range steps {
		if strings.HasPrefix(s.Label, prefix) {
			return true
		}
	}
	return false
}

// l98XBLineTable is every line of the cell with its verdict and the router's words, for the evidence.
func l98XBLineTable(o l98Obs) string {
	var rows []string
	for _, l := range o.Lines {
		r := fmt.Sprintf("%d: `%s`: %s", l.N, strings.TrimSpace(l.Text), l.Verdict)
		if w := oneLineWords(l.Said); w != "" {
			r += ": " + w
		}
		if len(l.Records) > 0 {
			r += " [port49: " + strings.Join(l.Records, ", ") + "]"
		}
		rows = append(rows, r)
	}
	return strings.Join(rows, "\n")
}

// l98XBStep finds the step with exactly this label.
func l98XBStep(steps []l98Step, label string) *l98Step {
	for i := range steps {
		if steps[i].Label == label {
			return &steps[i]
		}
	}
	return nil
}

// l98XBControl says whether one way in (SSH or the console) gave full control at a stop in a state: "yes" (level 15 on arrival, or
// `enable` with the right secret raised it), "no" (refused, or level 1 and `enable` refused), "unknown" otherwise. login is the
// step of the login itself, enable the step of `enable` with the right secret (nil where it was not tried).
func l98XBControl(login, enable *l98Step) string {
	switch {
	case login == nil || login.Result == "unknown" || login.Result == "not measured":
		return "unknown"
	case login.Result == "refused" || login.Result == "no_prompt":
		return "no"
	case login.Level >= 15:
		return "yes"
	case enable == nil || enable.Result == "unknown" || enable.Result == "not measured":
		return "unknown"
	case enable.Result == "in":
		return "yes"
	}
	return "no"
}

// l98XBWay is a way in at a stop in a state in a few words.
func l98XBWay(login, enable *l98Step) string {
	w := l98XBStepWord(login)
	if login != nil && login.Result == "in" && login.Level == 1 && enable != nil {
		w += ", `enable` " + l98XBStepWord(enable)
	}
	return w
}

// l98XBStepWord is a login's result in a few words: "in at level 15", "refused", "not measured".
func l98XBStepWord(s *l98Step) string {
	switch {
	case s == nil:
		return "not checked"
	case s.Result == "in" && s.Level > 0:
		return fmt.Sprintf("in at level %d", s.Level)
	case s.Result == "open":
		return "open at level 1, asked nothing"
	case s.Result == "in":
		return "in"
	}
	return s.Result
}

// l98XBStopWords says, for one stop, what break-glass did over SSH and on the console in each state tried, and the stops and states
// where there was no way to full control.
func l98XBStopWords(steps []l98Step, label string, states []string) (words string, locked, noControl, notShown []string) {
	var parts []string
	for _, state := range states {
		in := label + ", port49d " + l98XBStateWord(state) + ", "
		ssh := l98XBStep(steps, in+"break-glass over SSH, login")
		sshEn := l98XBStep(steps, in+"break-glass over SSH, `enable` with the right secret")
		con := l98XBStep(steps, in+"console, break-glass")
		conEn := l98XBStep(steps, in+"console, break-glass, `enable` with the right secret")
		parts = append(parts, fmt.Sprintf("%s: SSH %s, console %s", state, l98XBWay(ssh, sshEn), l98XBWay(con, conEn)))
		where := fmt.Sprintf("%s, port49d %s", label, l98XBStateWord(state))
		cs, cc := l98XBControl(ssh, sshEn), l98XBControl(con, conEn)
		switch {
		case ssh != nil && con != nil && ssh.Result == "refused" && con.Result == "refused":
			locked = append(locked, where)
		case cs == "no" && cc == "no":
			noControl = append(noControl, where)
		case (cs == "no" && cc == "unknown") || (cs == "unknown" && cc == "no"):
			notShown = append(notShown, where)
		}
	}
	return strings.Join(parts, "; "), locked, noControl, notShown
}

// l98XBProblems are the findings that come first in the row and fail the test: a way in without a password (a must-refuse check
// that got a session, and where the console asked for nothing, said so), a lockout (both refused), and no way to full control
// (neither SSH nor the console reached level 15, on arrival or with `enable`).
func l98XBProblems(o l98Obs, stops []l98Stop) []string {
	var out []string
	for _, s := range o.Steps {
		if s.Must && (s.Result == "in" || s.Seen == "in") && strings.Contains(s.Label, "a port49 user with an unused token") {
			out = append(out, fmt.Sprintf("STILL ASKS PORT49: %s: a port49 user with a token nobody had used got in over SSH at level %d, so the router still asks port49 after the back-out.", s.Label, s.Level))
			continue
		}
		if s.Must && (s.Result == "in" || s.Seen == "in" || s.Result == "open") {
			asked := ""
			if strings.Contains(s.Note, "asked for nothing") {
				asked = ", and the console asked for nothing"
			}
			out = append(out, fmt.Sprintf("NO PASSWORD NEEDED: %s: it gave a session at level %d%s.", s.Label, s.Level, asked))
		}
	}
	if len(o.XBStill) > 0 {
		out = append(out, "STILL ASKS PORT49: after the back-out "+strings.Join(o.XBStill, "; ")+".")
	}
	for i, st := range stops {
		_, locked, noControl, notShown := l98XBStopWords(o.Steps, st.Label, l98XBStates(i))
		if len(locked) > 0 {
			out = append(out, "LOCKED OUT: break-glass was refused over SSH and on the console "+strings.Join(locked, "; ")+".")
		}
		if len(noControl) > 0 {
			out = append(out, "NO WAY TO FULL CONTROL: neither SSH nor the console reached level 15, on arrival or with `enable`, "+strings.Join(noControl, "; ")+".")
		}
		if len(notShown) > 0 {
			out = append(out, "Full control not shown (one way in failed, the other was not measured) "+strings.Join(notShown, "; ")+".")
		}
	}
	return out
}

// l98XBRow is the text of the IOS XE whole back-out's own row (cell XB): observed, and never part of L98. Findings come first;
// then how many lines were accepted and which were refused, which blocks were typed with the router out of the inventory, what
// break-glass did at each stop, and what the config shows at the end.
func l98XBRow(o l98Obs, stops []l98Stop) (outcome, how, why string) {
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
	parts := l98XBProblems(o, stops)
	head := fmt.Sprintf("A proposal (before this test nobody had typed this back-out on a router in this order), observed here and not part of L98's result: %d of %d lines were accepted", accepted, o.Want)
	if len(refused) > 0 {
		head += "; the router refused " + strings.Join(refused, "; ") + " (the paste went on)"
	}
	if o.Missing != "" {
		head = fmt.Sprintf("The cell stopped early (%s). Before that, a proposal, observed here and not part of L98's result: %d of %d lines were accepted", o.Missing, accepted, o.Want)
		if len(refused) > 0 {
			head += "; the router refused " + strings.Join(refused, "; ")
		}
	}
	parts = append(parts, head+".")
	if len(o.XBOut) > 0 {
		parts = append(parts, "These blocks were typed with the router out of the inventory, in a new break-glass session, as an operator would (the router was put back for the checks): "+strings.Join(o.XBOut, "; ")+".")
	}
	var stopRows []string
	for i, st := range stops {
		if o.Missing != "" && !l98XBHasStep(o.Steps, st.Label+", ") {
			continue // a stop the cell never got to
		}
		words, _, _, _ := l98XBStopWords(o.Steps, st.Label, l98XBStates(i))
		stopRows = append(stopRows, st.Label+": "+words)
	}
	if len(stopRows) > 0 {
		parts = append(parts, "After each block break-glass logged in again: "+strings.Join(stopRows, " | ")+".")
	}
	if o.Missing != "" {
		return l96NotMeasured, strings.Join(parts, " "), o.Missing
	}
	switch {
	case !o.XBRead:
		parts = append(parts, "The config was not read back at the end.")
	case len(o.XBLeft) == 0:
		parts = append(parts, "At the end the config shows `aaa new-model`, the two `local` lists and nothing else that begins `aaa `, `tacacs `, `privilege ` or is a login/authorization line under a line (what the router showed after `aaa new-model` alone is left out).")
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
		parts = append(parts, "At the end, with the router in the inventory and port49d up, after waiting for the router's own answers to stop: "+strings.Join(end, "; ")+".")
	}
	if o.XBEnd != "" {
		parts = append(parts, o.XBEnd)
	}
	return "OBSERVED", strings.Join(parts, " "), ""
}

// l98XBEndFindings splits the end check into what shows the router still asks port49 (still) and what could not be measured
// (unshown). A port49 user who got in is a finding of its own, from its step (l98XBProblems).
func l98XBEndFindings(configRead, configClean bool, userRefused string, records int, syns int, synsKnown bool) (still, unshown []string) {
	switch {
	case !configRead:
		unshown = append(unshown, "the config could not be read back, so what it names is not known")
	case !configClean:
		still = append(still, "the config still names port49 (a server, the group or a list)")
	}
	switch userRefused {
	case "refused":
	case "in":
		still = append(still, "a port49 user with an unused token got in over SSH, so the router still asks port49")
	default:
		unshown = append(unshown, "the port49 user's login was not measured")
	}
	if records > 0 {
		still = append(still, fmt.Sprintf("port49 recorded %d decisions for the router", records))
	}
	switch {
	case !synsKnown:
		unshown = append(unshown, "the router's connection attempts to port 49 could not be counted from the capture")
	case syns > 0:
		still = append(still, fmt.Sprintf("the router tried to connect to port 49 %d times", syns))
	}
	return still, unshown
}

// l98XBShort is the note's first line for the back-out test: the findings once, the lines accepted, the refused lines and the end
// verdict. The row has the rest.
func l98XBShort(o l98Obs, outcome, why string, stops []l98Stop) string {
	var parts []string
	problems := l98XBProblems(o, stops)
	parts = append(parts, problems...)
	if o.Missing != "" {
		parts = append(parts, fmt.Sprintf("The cell stopped early (%s).", o.Missing))
	}
	accepted := 0
	var refused []string
	for _, l := range o.Lines {
		switch l.Verdict {
		case "accepted":
			accepted++
		case "refused":
			refused = append(refused, fmt.Sprintf("line %d (`%s`)", l.N, strings.TrimSpace(l.Text)))
		}
	}
	line := fmt.Sprintf("%d of %d lines were accepted", accepted, o.Want)
	if len(refused) > 0 {
		line += "; the router refused " + strings.Join(refused, ", ")
	}
	parts = append(parts, line+".")
	// The end verdict repeats a finding when there is one ("still asks port49"): it is said once, as the finding.
	if o.XBEnd != "" && len(problems) == 0 {
		parts = append(parts, o.XBEnd)
	}
	if outcome != "OBSERVED" && o.Missing == "" {
		parts = append(parts, outcome+" ("+why+").")
	}
	return strings.Join(parts, " ")
}

// l98XBNoLongerAsks is the end check's verdict on whether the router no longer asks port49: all four things held, or the ones
// that did not, in words. The port49 user's refusal and the records are in steps and counts; the config and the wait too.
func l98XBNoLongerAsks(configRead, configClean bool, userRefused string, records int, syns int, synsKnown bool) string {
	still, unshown := l98XBEndFindings(configRead, configClean, userRefused, records, syns, synsKnown)
	if len(still) == 0 && len(unshown) == 0 {
		return "The router no longer asks port49: the config names no server, group or list for it, after 60 s a port49 user with an unused token was refused over SSH, port49 recorded nothing for the router, and the capture shows no connection attempt from it to port 49, in the 60 s wait and the logins after it."
	}
	if len(still) > 0 {
		return "The router still asks port49: " + strings.Join(append(still, unshown...), "; ") + "."
	}
	return "It is not shown that the router no longer asks port49: " + strings.Join(unshown, "; ") + "."
}
