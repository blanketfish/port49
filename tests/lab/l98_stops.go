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

// l98StatesFor gives the port49d states tried at stop i of l98DStopPoints. Before the default login list is in (the first
// early stops: four with the console's own lists in the file, three without) no list asks port49d for a login, so only up and
// stopped are tried; from the list on, port49d answering ERROR is tried too.
func l98StatesFor(early int) func(i int) []string {
	return func(i int) []string {
		if i < early {
			return []string{"up", "stopped"}
		}
		return []string{"up", "stopped", "error"}
	}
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
	if len(steps) == 0 {
		return ""
	}
	var parts []string
	for _, st := range l98AfterChecks(steps) {
		var rows []string
		for _, c := range st.checks {
			switch {
			case c.step == nil:
				rows = append(rows, c.name+" not checked")
			case c.step.Result == "not measured" || c.step.Result == "unknown":
				rows = append(rows, c.name+" not measured")
			default:
				s := *c.step
				if strings.Contains(s.Note, "asked for") {
					s.Note = "" // what the console asked for is in the cell's table, not in this sentence
				}
				rows = append(rows, c.name+" "+l98StepWords(s))
			}
		}
		parts = append(parts, fmt.Sprintf("with port49d %s: %s", st.state, strings.Join(rows, "; ")))
	}
	return strings.Join(parts, "; ")
}

// l98AfterCheck is one login an operator makes after the file went in again, with the step that measured it (nil when the cell
// has none).
type l98AfterCheck struct {
	name string
	kind string // "port49 user", "ssh", "console"
	step *l98Step
}

type l98AfterState struct {
	state  string
	checks []l98AfterCheck
}

// l98AfterChecks finds, for each state after a resume, the steps of the logins an operator makes: a port49 user over SSH (with
// port49d up), break-glass over SSH, and break-glass on the console. EOS checks its console twice (before and after the SSH
// checks) and labels them so, so both are looked for; a login the cell has no step for is there with a nil step.
func l98AfterChecks(steps []l98Step) []l98AfterState {
	var out []l98AfterState
	for _, state := range []string{"up", "stopped"} {
		in := "port49d " + state + ", "
		find := func(match func(label string) bool) *l98Step {
			for i := range steps {
				if strings.Contains(steps[i].Label, in) && match(steps[i].Label) {
					return &steps[i]
				}
			}
			return nil
		}
		st := l98AfterState{state: state}
		if state == "up" {
			st.checks = append(st.checks, l98AfterCheck{"a port49 user over SSH", "port49 user", find(func(l string) bool { return strings.Contains(l, ", port49 user over SSH, login") })})
		}
		st.checks = append(st.checks, l98AfterCheck{"break-glass over SSH", "ssh", find(func(l string) bool { return strings.Contains(l, ", break-glass over SSH, login") })})
		console := func(when string) *l98Step {
			return find(func(l string) bool {
				return strings.Contains(l, ", console"+when+", break-glass") && strings.HasSuffix(l, ", break-glass")
			})
		}
		before, after := console(" (before the SSH checks)"), console(" (after the SSH checks)")
		if before == nil && after == nil {
			st.checks = append(st.checks, l98AfterCheck{"break-glass on the console", "console", console("")})
		} else {
			st.checks = append(st.checks,
				l98AfterCheck{"break-glass on the console (before the SSH checks)", "console", before},
				l98AfterCheck{"break-glass on the console (after the SSH checks)", "console", after})
		}
		out = append(out, st)
	}
	return out
}

// l98AfterUnintended lists what the logins after a resume did that nobody intended: with port49d up a port49 user in, break-glass
// refused over SSH, and on the console in on IOS XE (its console list is the router's own users) and refused on EOS (port49 is
// asked first and a deny is final); with port49d stopped break-glass in over SSH and on the console. A check that was not
// measured is not a result and is not listed.
//
// conOff is IOS XE with the console's own lists off, the file as it ships: the console follows the default lists, so with
// port49d up it refuses break-glass as SSH does, and with port49d stopped it is expected to give level 15 (the default exec
// list, through `aaa authorization console`).
func l98AfterUnintended(steps []l98Step, xe, conOff bool) []string {
	var out []string
	for _, st := range l98AfterChecks(steps) {
		for _, c := range st.checks {
			if c.step == nil || c.step.Result == "not measured" || c.step.Result == "unknown" || c.step.Result == "no_prompt" {
				continue
			}
			want := "in"
			switch {
			case st.state == "up" && c.kind == "ssh":
				want = "refused"
			case st.state == "up" && c.kind == "console" && (!xe || conOff):
				want = "refused"
			}
			if c.step.Result != want {
				out = append(out, fmt.Sprintf("%s with port49d %s was %s, where %s was expected", c.name, st.state, l98StepWords(*c.step), want))
				continue
			}
			// The level an operator needs after the whole file: 15 for a port49 user, for the IOS XE console in both states and
			// for break-glass over SSH with port49d stopped; the EOS console with port49d stopped gives level 1 (L96).
			level := 0
			switch {
			case c.kind == "port49 user", c.kind == "console" && xe, c.kind == "ssh" && st.state == "stopped":
				level = 15
			case c.kind == "console" && !xe && st.state == "stopped":
				level = 1
			}
			if want == "in" && level > 0 && c.step.Level > 0 && c.step.Level != level {
				out = append(out, fmt.Sprintf("%s with port49d %s was in at level %d, where level %d was expected", c.name, st.state, c.step.Level, level))
			}
		}
	}
	return out
}

// l98ResumeShort is the "In short" row of a resume cell: which login finished the paste, what the logins did after it, and
// whether any of them did what nobody intended (odd). The try with the router taken out of the inventory runs no checks after
// it, and the row says so.
func l98ResumeShort(o l98Obs, xe bool) (row string, odd bool) {
	head := fmt.Sprintf("%s (%s): ", o.ID, o.ResumeStop)
	var fin *l98Attempt
	for i := range o.Resume {
		if o.Resume[i].Finished() {
			fin = &o.Resume[i]
			break
		}
	}
	if fin == nil {
		return head + "the whole file did not go in again by any login tried.", false
	}
	row = "the whole file went in again as " + fin.Who + ", and the running config shows every line"
	if strings.Contains(fin.Who, "taken out of the inventory") {
		row += "; no checks were made after it, because the router was out of the inventory."
		return head + row, false
	}
	row += "."
	if after := l98AfterWords(o.Steps); after != "" {
		row += " After it, " + after + "."
	}
	if un := l98AfterUnintended(o.Steps, xe, o.ConsoleOff); len(un) > 0 {
		return head + "UNEXPECTED after the resume: " + strings.Join(un, "; ") + ". " + row, true
	}
	return head + row, false
}

// l98ProvedBy is l98StepProved for a group of checks where the default login list may be in (loginIn): the list asks port49
// for every login, so the state is proved only if one of the records is port49's `redeem` of a login in that state. A record
// of an `enable` alone can be there when the router let the login in by itself and asked port49d only for the secret.
func l98ProvedBy(need string, recs []string, listening, loginIn bool) bool {
	if !l98StepProved(need, recs, listening) {
		return false
	}
	if !loginIn || (need != "port49_up" && need != "port49_error") {
		return true
	}
	return slices.ContainsFunc(recs, func(r string) bool {
		return strings.HasPrefix(r, "redeem ") && l98StepProved(need, []string{r}, true)
	})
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
	// MustTotal and MustRefused count the checks that must be refused (a wrong console password, a wrong or empty `enable`
	// secret) in cells S and O, and how many of them were measured as refused: a cell is OBSERVED when any one check was
	// measured, so the sentence says how many were.
	MustTotal, MustRefused int
	// Open counts the console checks that found the IOS XE console open at level 1 and asking for nothing, at the two stops
	// before `login authentication CONSOLE` (no password was typed there, so none got in).
	Open int
	// ThirdStop says what the stop after `login authentication CONSOLE` showed (l98ThirdStopWords), where the console was open before.
	ThirdStop string
	// Unexpected are the resume rows where a login after the paste did what nobody intended; they come first.
	Unexpected []string
	Resume     []string
	// Closing is the stop that closes an open console (l98ClosingStop); empty means the console's own login line.
	Closing string
}

// l98OpenConsoleExpected says whether an IOS XE console that asks for nothing is what G measured at this stop: after
// `aaa new-model` alone (measured), and after the servers and the group (expected, not measured). From the third stop on, an
// open console is a FAIL.
//
// With the console's own lists off (conOff) the default login list is what closes the console, so it is expected open at the
// stop after `aaa authorization console` too, and at cell O's one stop, where the enable line is in ahead of the default
// lists (both expected, not measured).
func l98OpenConsoleExpected(xe, conOff bool, where string) bool {
	return xe && (strings.HasPrefix(where, "after `aaa new-model`") || strings.HasPrefix(where, "after the servers and the group") ||
		conOff && (strings.HasPrefix(where, l98StopAuthorizationConsole) || strings.HasPrefix(where, "after the enable line, in a rejected order")))
}

// l98ClosingStop is the stop whose line closes a console that asked for nothing: the console's own login line where the file
// has one, the default login list where it has not.
func l98ClosingStop(conOff bool) string {
	if conOff {
		return l98StopLoginList
	}
	return "after `login authentication CONSOLE`"
}

// l98OpenAs is what an open console, where that is expected, comes to by its level: "open" at level 1 only; at any higher level
// it stays "in" (a FAIL, since a console that asks nothing and gives level 15 is the worst finding of the pass); with the
// level unread (0) it is "not measured".
func l98OpenAs(level int) (result, note string) {
	switch level {
	case 1:
		return "open", fmt.Sprintf("level 1, %s", l98AskedWords(nil))
	case -1, 0:
		return "not measured", "the console was open and asked for nothing, and its level could not be read"
	}
	return "in", ""
}

// l98ThirdStopWords says what the console did at the stop after `login authentication CONSOLE`, the first where an open console
// would be a FAIL: closed (every wrong password refused), not closed (one was let in), or not measured.
func l98ThirdStopWords(steps []l98Step, closing string) string {
	var refused, in, other int
	for _, s := range steps {
		if !strings.HasPrefix(s.Label, closing) || !s.Must || !strings.Contains(s.Label, ", console") {
			continue
		}
		switch s.Result {
		case "refused":
			refused++
		case "in", "open":
			in++
		default:
			other++
		}
	}
	switch {
	case in > 0:
		return fmt.Sprintf("The next stop, %s, did not close it: %d console checks there gave a session (a FAIL).", closing, in)
	case refused > 0 && other == 0:
		return fmt.Sprintf("The next stop, %s, closed it: all %d wrong console passwords were refused.", closing, refused)
	case refused > 0:
		return fmt.Sprintf("The next stop, %s, refused %d wrong console passwords; %d checks there were not measured.", closing, refused, other)
	}
	return "The console checks at the next stop, " + closing + ", were not measured."
}

// l98OpenCount counts the console checks that found the console open and asking for nothing where that is expected.
func l98OpenCount(steps []l98Step) (n int) {
	for _, s := range steps {
		if s.Result == "open" {
			n++
		}
	}
	return n
}

// l98MustCounts counts the steps that must be refused, and those of them that were. A console that was open and asked for
// nothing where that is expected (l98OpenConsoleExpected) is counted apart, by l98OpenCount.
func l98MustCounts(steps []l98Step) (total, refused int) {
	for _, s := range steps {
		if s.Must && s.Result != "open" {
			total++
			if s.Result == "refused" {
				refused++
			}
		}
	}
	return total, refused
}

// l98StopsInShort is the note's first line. It says no wrong password or secret gave a session only for the checks that were
// measured, and how many were not.
func l98StopsInShort(in l98StopsInShortInput) string {
	parts := slices.Clone(in.Unexpected)
	switch {
	case in.S == "FAIL" || in.O == "FAIL":
		parts = append(parts, "a wrong console password or a wrong or empty `enable` secret gave a session or level 15: see the cell that says FAIL.")
	case in.S == "OBSERVED" && in.O == "OBSERVED" && in.MustTotal > 0 && in.MustRefused == in.MustTotal:
		parts = append(parts, fmt.Sprintf("no wrong console password and no wrong or empty `enable` secret gave a session or level 15 in any state tried: all %d of those checks were refused.", in.MustTotal))
	case in.S == "OBSERVED" && in.O == "OBSERVED" && in.MustRefused > 0:
		parts = append(parts, fmt.Sprintf("none of the wrong console passwords and wrong or empty `enable` secrets that were measured gave a session or level 15 (%d refused, %d not measured).", in.MustRefused, in.MustTotal-in.MustRefused))
	case in.S == "OBSERVED" && in.O == "OBSERVED":
		parts = append(parts, fmt.Sprintf("whether a wrong console password or a wrong or empty `enable` secret gives a session is not shown: none of the %d checks was measured as refused.", in.MustTotal))
	default:
		parts = append(parts, fmt.Sprintf("whether a wrong console password or a wrong or empty `enable` secret gives a session is not shown: cell S was %s and cell O was %s.", in.S, in.O))
	}
	if in.Open > 0 {
		before := "`login authentication CONSOLE`"
		if in.Closing == l98StopLoginList {
			before = "the default login list"
		}
		parts = append(parts, fmt.Sprintf("The IOS XE console was open at level 1 and asked for nothing in %d checks at the stops before %s (no password was typed there). %s", in.Open, before, in.ThirdStop))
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
