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
			return l98Stop{After: i + 1, Label: "after the enable line, in a rejected order, never shipped (the enable line ahead of the default lists)"}, nil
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
func l98ErrorConsoleSummaryFor(cell string, steps []l98Step) string {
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
		return fmt.Sprintf("Break-glass on the console with port49d answering ERROR was not tried in cell %s.", cell)
	}
	out := fmt.Sprintf("With port49d answering ERROR, break-glass on the console was in at level 15 in cell %s at %d of the %d stops where ERROR was tried", cell, ok, total)
	if len(not) > 0 {
		out += "; not at: " + strings.Join(not, "; ")
	}
	return out + "."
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
	Arrived                  int    // the level the login arrived at
	Raised                   bool   // `enable` with the router's own secret raised it
	Level                    int    // the level the paste was made at
	Why                      string // why it did not get in, or why it could not paste
	Lines, Refused, NoAnswer int
	First                    string // the first refused line, masked
	ReadBack                 string // the running config against the whole file: "all", "missing" or "unread"
	Typed                    bool   // the try typed at least one line: the router is no longer as the break left it
}

// Finished is true when the whole file went in again: logged in, at a level that could paste it, every line accepted, and the
// running config read back shows every one.
func (a l98Attempt) Finished() bool {
	return a.In && a.Why == "" && a.Lines > 0 && a.Refused == 0 && a.NoAnswer == 0 && a.ReadBack == "all"
}

// l98ResumeOrder is the order of the tries in resume cell n (1 to 4). The port49 user comes ahead of the console in R2 and
// R4: the file tells people to paste with a port49 login, and the console, which arrives at level 15, would otherwise finish
// first every time. The router taken out of the inventory is always last.
func l98ResumeOrder(n int) []string {
	bg, con, user, out := "break-glass over SSH", "break-glass on the console", "a port49 user over SSH", "break-glass over SSH with the router taken out of the inventory"
	if n == 2 || n == 4 {
		return []string{bg, user, con, out}
	}
	return []string{bg, con, user, out}
}

// l98BlockHead is the first line of the block the line at index after belongs to, when that line is indented (or is the
// `exit` that ends a block), and false when it stands on its own. A paste that stops inside a block goes on by typing the
// head again: the checks leave the session at the top of the configuration.
func l98BlockHead(lines []string, after int) (string, bool) {
	if after < 0 || after >= len(lines) {
		return "", false
	}
	if next := lines[after]; !strings.HasPrefix(next, " ") && strings.TrimSpace(next) != "exit" {
		return "", false
	}
	for i := after - 1; i >= 0; i-- {
		if !strings.HasPrefix(lines[i], " ") && strings.TrimSpace(lines[i]) != "exit" {
			return lines[i], true
		}
	}
	return "", false
}

// l98Segments are the lines to type to reach each stop, one segment per stop: the first from the start, each later one from
// the previous stop, with the block's head first when the previous stop was inside a block.
func l98Segments(lines []string, stops []l98Stop) [][]string {
	var out [][]string
	prev := 0
	for i, st := range stops {
		var seg []string
		if i > 0 {
			if head, ok := l98BlockHead(lines, prev); ok {
				seg = append(seg, head)
			}
		}
		seg = append(seg, lines[prev:st.After]...)
		out = append(out, seg)
		prev = st.After
	}
	return out
}

// l98PlayModes plays the segments at the level of configuration modes. Each segment starts at the top of the configuration
// (where a check leaves the session). An indented line, or `exit`, is valid only inside a block, which a line opens when the
// next line in the segment is indented. It returns the first line typed in the wrong mode.
func l98PlayModes(segments [][]string) error {
	for si, seg := range segments {
		inBlock := false
		for i, ln := range seg {
			indented := strings.HasPrefix(ln, " ")
			switch {
			case indented || strings.TrimSpace(ln) == "exit":
				if !inBlock {
					return fmt.Errorf("segment %d: %q is typed at the top of the configuration, where it is not valid", si+1, ln)
				}
				if strings.TrimSpace(ln) == "exit" {
					inBlock = false
				}
			default:
				inBlock = i+1 < len(seg) && (strings.HasPrefix(seg[i+1], " ") || strings.TrimSpace(seg[i+1]) == "exit")
			}
		}
	}
	return nil
}

// l98GradeResume grades a resume cell by its tries: a wrong password or secret that was accepted is a FAIL first, a cell that
// stopped or tried nothing is not measured, and anything else is observed, with what each try did and, when a try finished,
// what an operator can do afterwards.
func l98GradeResume(o l98Obs) l96Cell {
	var c l96Cell
	for _, s := range o.Steps {
		if s.Must && (s.Result == "in" || s.Seen == "in") {
			c.Outcome, c.How = "FAIL", fmt.Sprintf("%s: it gave a session at level %d", s.Label, s.Level)
			return c
		}
	}
	switch {
	case o.Missing != "":
		c.Outcome, c.Why = l96NotMeasured, o.Missing
	case len(o.Resume) == 0:
		c.Outcome, c.Why = l96NotMeasured, "no_attempt_was_made"
	default:
		c.Outcome, c.How = "OBSERVED", l98ResumeWords(o.Resume)
		if after := l98AfterWords(o.Steps); after != "" {
			c.How += " After it, " + after
		}
	}
	return c
}

// l98AfterWords says what an operator can do once the whole file went in again: who gets in with port49d up, and whether
// break-glass gets in over SSH with it stopped. A check whose state was not shown is "not measured", never a result.
func l98AfterWords(steps []l98Step) string {
	find := func(state, kind string) string {
		for _, s := range steps {
			if strings.Contains(s.Label, "port49d "+state+", ") && strings.Contains(s.Label, kind) {
				if s.Result == "not measured" || s.Result == "unknown" {
					return kind + " not measured"
				}
				return kind + " " + l98StepWords(s)
			}
		}
		return ""
	}
	names := map[string]string{"port49 user over SSH, login": "a port49 user over SSH", "break-glass over SSH, login": "break-glass over SSH", "console, break-glass": "break-glass on the console"}
	var parts []string
	for _, st := range []struct {
		state string
		kinds []string
	}{{"up", []string{"port49 user over SSH, login", "break-glass over SSH, login", "console, break-glass"}}, {"stopped", []string{"break-glass over SSH, login"}}} {
		var rows []string
		for _, k := range st.kinds {
			if w := find(st.state, k); w != "" {
				rows = append(rows, strings.Replace(w, k, names[k], 1))
			}
		}
		if len(rows) > 0 {
			parts = append(parts, fmt.Sprintf("with port49d %s: %s", st.state, strings.Join(rows, "; ")))
		}
	}
	return strings.Join(parts, "; ")
}

// l98MarkUnprovedStep turns a check whose state port49's own records did not show into "not measured": its result is never
// printed as "in" or "refused", what the switch did is kept in Seen (a wrong secret that got in is still a FAIL), and the note
// says what was missing.
func l98MarkUnprovedStep(s *l98Step) {
	if s.Need == "" || s.Proved || s.Result == "unknown" || s.Result == "not measured" {
		return
	}
	s.Seen, s.Result = s.Result, "not measured"
	switch s.Need {
	case "port49_up":
		s.Note = "no port49 record shows that port49d was asked for this login"
	case "port49_error":
		s.Note = "no port49 record of store_unavailable shows that port49d answered ERROR for this login"
	default:
		s.Note = "port49d was listening, or port49 recorded a request, so it was not stopped"
	}
}

// l98StopsInShortInput is what "In short" is built from: the outcomes of cells S and O, the ERROR console sentence, and one
// sentence per resume cell.
type l98StopsInShortInput struct {
	S, O         string
	ErrorConsole string
	Resume       []string
}

// l98StopsInShort is the note's first line. It says no wrong password or secret gave a session only when the cells that tried
// them were both observed.
func l98StopsInShort(in l98StopsInShortInput) string {
	var parts []string
	switch {
	case in.S == "FAIL" || in.O == "FAIL":
		parts = append(parts, "a wrong console password or a wrong or empty `enable` secret gave a session or level 15: see the cell that says FAIL.")
	case in.S == "OBSERVED" && in.O == "OBSERVED":
		parts = append(parts, "no wrong console password and no wrong or empty `enable` secret gave a session or level 15 in any state tried.")
	default:
		parts = append(parts, fmt.Sprintf("whether a wrong console password or a wrong or empty `enable` secret gives a session is not shown: cell S was %s and cell O was %s.", in.S, in.O))
	}
	if in.ErrorConsole != "" {
		parts = append(parts, in.ErrorConsole)
	}
	parts = append(parts, in.Resume...)
	return strings.Join(parts, " ")
}

// l98ResumeWords says what each attempt did, in the order tried.
func l98ResumeWords(atts []l98Attempt) string {
	if len(atts) == 0 {
		return "no attempt was made."
	}
	var out []string
	for _, a := range atts {
		arrival := fmt.Sprintf("in at level %d", a.Level)
		if a.Raised {
			arrival = fmt.Sprintf("arrived at level %d; `enable` with the router's own secret raised it to %d", a.Arrived, a.Level)
		} else if a.Arrived > 0 && a.Arrived != a.Level {
			arrival = fmt.Sprintf("arrived at level %d", a.Arrived)
		}
		switch {
		case !a.In:
			out = append(out, fmt.Sprintf("%s: not in (%s)", a.Who, a.Why))
		case a.Why != "":
			out = append(out, fmt.Sprintf("%s: %s, but %s", a.Who, arrival, a.Why))
		case a.Finished():
			out = append(out, fmt.Sprintf("%s: %s; the whole file went in (%d lines) and the running config shows every line", a.Who, arrival, a.Lines))
		case a.Refused > 0:
			out = append(out, fmt.Sprintf("%s: %s, %d of %d lines refused, the first `%s`", a.Who, arrival, a.Refused, a.Lines, a.First))
		case a.NoAnswer == 0 && a.Lines > 0 && a.ReadBack == "missing":
			out = append(out, fmt.Sprintf("%s: %s; every line was accepted but not every line is in the running config", a.Who, arrival))
		case a.NoAnswer == 0 && a.Lines > 0 && a.ReadBack != "all":
			out = append(out, fmt.Sprintf("%s: %s; every line was accepted but the running config could not be read back", a.Who, arrival))
		default:
			out = append(out, fmt.Sprintf("%s: %s, the paste did not finish (%d lines sent, %d unanswered)", a.Who, arrival, a.Lines, a.NoAnswer))
		}
	}
	return strings.Join(out, "; ") + "."
}
