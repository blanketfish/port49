package lab

import (
	"fmt"
	"strings"
)

// The save check: after the last line of the file, who can run `write memory`. "Saved" means the file's AAA lines are in
// `show startup-config` afterwards, not that the command printed OK. Observed, never graded.

// l98SaveAttempt is one try at `write memory`. Ran is "ran" (the router answered at a prompt), "refused" (command
// authorization or the router said no), "no_prompt" (no prompt came back) or "not_tried". Before and After are the file's
// AAA lines found in startup-config before and after; Total is how many the file has. Asked and Words are what the router
// asked a person to answer, if anything.
type l98SaveAttempt struct {
	Who           string
	Ran           string
	Read          bool
	Before, After int
	Total         int
	Asked         bool
	Words         string
}

// l98EraseCommands are the commands that erase the startup config, in the order the check tries them. IOS XE has one; EOS
// documents two, and the switch takes whichever it takes.
func l98EraseCommands(xe bool) []string {
	if xe {
		return []string{"erase startup-config"}
	}
	return []string{"write erase", "erase startup-config"}
}

// l98EraseTook says whether the words a switch printed for an erase command hold no refusal: no refusal phrase, and no line
// that starts "% " (how both platforms word an error; a "%SYS-" syslog line has no space and is not one). It does not show the
// erase happened; the read of startup-config afterwards does.
func l98EraseTook(words string) bool {
	for _, ln := range strings.Split(words, "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "% ") {
			return false
		}
	}
	lower := strings.ToLower(words)
	for _, no := range []string{"invalid input", "incomplete command", "ambiguous command", "authorization denied", "authorization failed"} {
		if strings.Contains(lower, no) {
			return false
		}
	}
	return true
}

// l98EraseOutcome is what the note may say about one erase command: no prompt came back (the read failed or timed out), the
// command was refused, or no refusal wording was seen, which does not show the erase happened.
func l98EraseOutcome(noPrompt, refused bool) string {
	switch {
	case noPrompt:
		return "no prompt came back"
	case refused:
		return "was refused"
	}
	return "no refusal wording seen; this does not show the erase happened"
}

// l98AAALines are the file's AAA commands: the lines that decide who gets in, which the check looks for in startup-config.
func l98AAALines(file []string) []string {
	var out []string
	for _, ln := range file {
		if strings.HasPrefix(strings.TrimSpace(ln), "aaa ") && !strings.HasPrefix(ln, " ") {
			out = append(out, strings.TrimSpace(ln))
		}
	}
	return out
}

// l98SaveShown reads what `show startup-config | include aaa` printed: how many of the file's AAA lines are in it, how
// many the file has, and whether the router says it has no startup-config at all.
func l98SaveShown(startup string, file []string) (present, total int, absent bool) {
	lower := strings.ToLower(startup)
	absent = strings.Contains(lower, "startup-config is not present") || strings.Contains(lower, "no startup-config")
	shown := l98Shown(startup)
	aaa := l98AAALines(file)
	for _, ln := range aaa {
		if shown[ln] {
			present++
		}
	}
	return present, len(aaa), absent
}

// l98SaveReadable says whether a reading of `show startup-config | include aaa` can be believed: the file's AAA lines are in
// it, or the router says it has no startup-config, or its answer holds no error words and port49 did not deny the command.
// An error answer would otherwise read as "none of the lines is there".
func l98SaveReadable(words string, present int, absent, denied bool) bool {
	if present > 0 || absent {
		return true
	}
	if denied {
		return false
	}
	lower := strings.ToLower(words)
	for _, bad := range []string{"invalid input", "incomplete command", "ambiguous command", "authorization", "error", "unable", "cannot", "can't", "denied", "failed", "no such file"} {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	for _, ln := range strings.Split(words, "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "%") {
			return false
		}
	}
	return true
}

// l98SaveOutcome says what an attempt showed: "saved" (all the lines in startup-config afterwards and none before),
// "refused", "not_saved" (it ran and no AAA line got there), "partly_saved", "not_provable" (startup-config already held
// lines, so this attempt can't be credited), or "unknown" (no readback, no answer, or a refusal after which the file grew).
func l98SaveOutcome(a l98SaveAttempt) string {
	if !a.Read {
		return "unknown"
	}
	switch a.Ran {
	case "refused":
		if a.After > a.Before {
			return "unknown"
		}
		return "refused"
	case "ran":
		switch {
		case a.Before > 0:
			return "not_provable"
		case a.After >= a.Total && a.Total > 0:
			return "saved"
		case a.After > 0:
			return "partly_saved"
		}
		return "not_saved"
	}
	return "unknown"
}

// l98SaveSentence is the note's words for the attempts, in the order they were made. "" for none.
func l98SaveSentence(as []l98SaveAttempt) string {
	if len(as) == 0 {
		return ""
	}
	var parts []string
	for _, a := range as {
		var s string
		switch l98SaveOutcome(a) {
		case "saved":
			s = fmt.Sprintf("%s saved it (%d of %d AAA lines are in startup-config)", a.Who, a.After, a.Total)
		case "refused":
			s = a.Who + " was refused"
		case "not_saved":
			s = fmt.Sprintf("%s ran it and none of the %d AAA lines is in startup-config", a.Who, a.Total)
		case "partly_saved":
			s = fmt.Sprintf("%s ran it and %d of %d AAA lines are in startup-config", a.Who, a.After, a.Total)
		case "not_provable":
			s = a.Who + ": not shown: startup-config already held the lines"
		default:
			s = fmt.Sprintf("%s: not read (%s", a.Who, strings.ReplaceAll(a.Ran, "_", " "))
			if a.Words != "" {
				s += "; " + a.Words
			}
			s += ")"
		}
		if a.Asked {
			s += "; the router asked: " + a.Words
		}
		parts = append(parts, s)
	}
	// No full stop: the sentence is joined into a longer one, where the next part follows a semicolon.
	return "`write memory`: " + strings.Join(parts, "; ")
}
