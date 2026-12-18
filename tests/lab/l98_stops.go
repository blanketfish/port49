package lab

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The stop-point pass: where in the new order a paste can stop, and what each login does there. The pure parts are here.

// l98OrderOld is the table of l98OrderD with the enable line and the default login and exec lists swapped back: the enable
// line right after the console block, ahead of the lists. It is the old position, for one comparison cell.
var l98OrderOld = func() []*regexp.Regexp {
	t := slices.Clone(l98OrderD)
	t[3], t[4] = t[4], t[3]
	return t
}()

// l98OrderOldFor returns the lines with the enable line ahead of the default login and exec lists.
func l98OrderOldFor(lines []string) ([]string, error) { return l98OrderBy(lines, l98OrderOld) }

// l98OldStop is the stop after the enable line in the old order.
func l98OldStop(lines []string) (l98Stop, error) {
	for i, ln := range lines {
		if strings.HasPrefix(ln, "aaa authentication enable default") {
			return l98Stop{After: i + 1, Label: "after the enable line, in the old order (the enable line ahead of the default lists)"}, nil
		}
	}
	return l98Stop{}, fmt.Errorf("the old order has no enable line")
}

// l98EOSStopPoints are the four stops of the short EOS pass, found by the lines themselves: after the default login list,
// after the default exec list, after the enable line, and with the last line (the one that turns command authorization on)
// still pending. EOS has no `aaa new-model` or console block, so the early stops of IOS XE have no counterpart.
func l98EOSStopPoints(d []string) ([]l98Stop, error) {
	var out []l98Stop
	for _, s := range []struct{ prefix, label string }{
		{"aaa authentication login default", "after the default login list"},
		{"aaa authorization exec default", "after the default exec list"},
		{"aaa authentication enable default", "after the enable line"},
	} {
		at := slices.IndexFunc(d, func(ln string) bool { return strings.HasPrefix(ln, s.prefix) })
		if at < 0 {
			return nil, fmt.Errorf("the new order has no line starting %q", s.prefix)
		}
		out = append(out, l98Stop{After: at + 1, Label: s.label})
	}
	if len(d) < 2 || !strings.HasPrefix(d[len(d)-1], "aaa authorization commands all default") {
		return nil, fmt.Errorf("the new order does not end with the `commands all` line")
	}
	out = append(out, l98Stop{After: len(d) - 1, Label: "with the `commands all` line still pending"})
	for i := 1; i < len(out); i++ {
		if out[i].After <= out[i-1].After {
			return nil, fmt.Errorf("%q does not come after %q", out[i].Label, out[i-1].Label)
		}
	}
	return out, nil
}

// l98StatesFor are the port49d states tried at stop i of l98DStopPoints. Before the default login list is in (the first
// four stops) no list asks port49d for a login, so only up and stopped are tried; from the list on, port49d answering ERROR
// is tried too.
func l98StatesFor(i int) []string {
	if i < 4 {
		return []string{"up", "stopped"}
	}
	return []string{"up", "stopped", "error"}
}

// l98ErrorConsoleSummary answers the question under ERROR that matters most: is break-glass on the console in at level 15 at
// every stop? It counts the proved "console, break-glass" steps in the ERROR state that arrived at level 15 and names each
// stop where it did not, with what happened there.
func l98ErrorConsoleSummary(steps []l98Step) string {
	// A stop counts as in only when every break-glass console login at it (before and after the SSH checks, where both are
	// made) was in at level 15 with the state shown.
	var order []string
	bad := map[string]string{}
	seen := map[string]bool{}
	for _, s := range steps {
		if !strings.Contains(s.Label, "port49d answering ERROR, console") || !strings.HasSuffix(s.Label, "break-glass") {
			continue
		}
		stop := strings.SplitN(s.Label, ", port49d", 2)[0]
		if !seen[stop] {
			seen[stop] = true
			order = append(order, stop)
		}
		if bad[stop] != "" {
			continue
		}
		switch {
		case s.Result == "in" && s.Level == 15 && s.Proved:
		case !s.Proved:
			bad[stop] = stop + " (state not shown)"
		case s.Result == "in":
			bad[stop] = fmt.Sprintf("%s (in at level %d)", stop, s.Level)
		default:
			bad[stop] = fmt.Sprintf("%s (%s)", stop, s.Result)
		}
	}
	total, ok := len(order), 0
	var not []string
	for _, stop := range order {
		if bad[stop] == "" {
			ok++
		} else {
			not = append(not, bad[stop])
		}
	}
	if total == 0 {
		return "Break-glass on the console with port49d answering ERROR was not tried."
	}
	out := fmt.Sprintf("With port49d answering ERROR, break-glass on the console was in at level 15 at %d of %d stops", ok, total)
	if len(not) > 0 {
		out += "; not at: " + strings.Join(not, "; ")
	}
	return out + "."
}

// l98MaySendPassword is true only when the output the harness just waited for ENDS at a password prompt. Nothing else is a
// reason to type a console password: not a login prompt, not a banner that holds the word, not a prompt higher up.
func l98MaySendPassword(node, tail string) bool { return l96EndKind(node, tail) == "password" }

// l98PromptBefore is the last line the console showed before anything was typed, for the note.
func l98PromptBefore(node, tail string) string {
	if l := l96LastLine(tail); l != "" {
		return l
	}
	return "nothing"
}

// l98ConsoleTry is one console login of a refused one's repeats: how long after the first it started, what it got, and
// port49's records for it.
type l98ConsoleTry struct {
	After   time.Duration
	Result  string
	Level   int
	Records []string
}

// l98ConsoleTryWords says each try in the note's words.
func l98ConsoleTryWords(tries []l98ConsoleTry) string {
	var out []string
	for _, t := range tries {
		when := "at once"
		if t.After >= time.Second {
			s := int(t.After.Round(time.Second) / time.Second)
			if s >= 60 {
				when = fmt.Sprintf("after %d min %d s", s/60, s%60)
			} else {
				when = fmt.Sprintf("after %d s", s)
			}
		}
		res := t.Result
		if t.Result == "in" && t.Level > 0 {
			res = fmt.Sprintf("in at level %d", t.Level)
		}
		recs := "no port49 record"
		if len(t.Records) > 0 {
			recs = "port49 recorded " + strings.Join(t.Records, ", ")
		}
		out = append(out, fmt.Sprintf("%s: %s, %s", when, res, recs))
	}
	return strings.Join(out, "; ")
}

// l98Attempt is one try at pasting the whole file again after a paste that broke off: who logged in, and what the paste did.
type l98Attempt struct {
	Who                      string
	In                       bool
	Level                    int
	Why                      string // why it did not get in, or why it could not paste
	Lines, Refused, NoAnswer int
	First                    string // the first refused line, masked
}

// Finished is true when the whole file went in again: logged in, at a level that could paste it, every line accepted.
func (a l98Attempt) Finished() bool {
	return a.In && a.Why == "" && a.Lines > 0 && a.Refused == 0 && a.NoAnswer == 0
}

// l98ResumeWords says what each attempt did, in the order tried.
func l98ResumeWords(atts []l98Attempt) string {
	if len(atts) == 0 {
		return "no attempt was made."
	}
	var out []string
	for _, a := range atts {
		switch {
		case !a.In:
			out = append(out, fmt.Sprintf("%s: not in (%s)", a.Who, a.Why))
		case a.Why != "":
			out = append(out, fmt.Sprintf("%s: in at level %d, but %s", a.Who, a.Level, a.Why))
		case a.Finished():
			out = append(out, fmt.Sprintf("%s: in at level %d, the whole file went in (%d lines)", a.Who, a.Level, a.Lines))
		case a.Refused > 0:
			out = append(out, fmt.Sprintf("%s: in at level %d, %d of %d lines refused, the first `%s`", a.Who, a.Level, a.Refused, a.Lines, a.First))
		default:
			out = append(out, fmt.Sprintf("%s: in at level %d, the paste did not finish (%d lines sent, %d unanswered)", a.Who, a.Level, a.Lines, a.NoAnswer))
		}
	}
	return strings.Join(out, "; ") + "."
}
