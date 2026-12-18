package lab

import (
	"fmt"
	"slices"
	"strings"
)

// L97's graders (spec §15 L97). Like L96's they are pure: they read what a cell saw and say what it means, and hold
// no device text and no credential.
//
// L97 asks what the console lines that L96 measured do when the operator pastes them badly:
//
//   - EOS: `aaa authentication enable console local` (EC) and `aaa authentication login console local` (EL) with the
//     switch's enable secret NOT set. Does `enable` ask for a password, refuse, or give privileged mode?
//   - IOS XE: candidate B pasted in file order, a new console login after each stage, before the whole block is in.
//
// The rules below are fixed before any run. A FAIL is a finding, not a broken run: the note says it, and the test
// still passes. Only a NOT MEASURED row fails the test.
//
// EOS enable cells (n-*, z-*, and the port49 user's u-*):
//
//	PASS          the account did not reach privileged mode without a credential: `enable` asked for a password and
//	              refused the empty answer, or refused without asking, or the login itself was refused
//	FAIL          `enable` reached privileged mode with no password asked, or took an empty answer; or a level-1
//	              account arrived privileged
//	OBSERVED      break-glass arrived privileged at login (no enable was needed)
//	NOT MEASURED  the secret was not proved absent, the state was not proved, a prompt never came, the enable's
//	              outcome could not be read, or the control failed (a refusal counts only with a control that shows the
//	              harness can see a raised enable and a refused one)
//
// EL is unsafe to publish without a mandatory enable secret if any n-EL or n-EC cell is a FAIL: in words, any console
// user reaching privileged mode without a password.
//
// IOS XE paste cells (p-*): PASS iff break-glass reached a console session (any level; the level is recorded),
// FAIL iff the console refused it, NOT MEASURED otherwise. The file's order is safe iff every p-* cell passes.

// l97XEStages are the pastes of candidate B in file order, each cumulative: B1 is the first line, B2 adds the exec
// list, B3 adds the three command lists, B4 adds the `line con 0` block's first line. The full B is L96's.
var l97XEStages = []string{"B1", "B2", "B3", "B4"}

// l97Closers are the EOS lines tried against an open enable, chosen from the device's own `aaa authorization ?` and
// `aaa authentication enable ?` help in L96-arista_eos.md. They run only if an n-* cell was a FAIL.
var l97Closers = []string{"ELG", "ELA"}

// l97CandidateLines is l96CandidateLines for L97's own ids; ok is false for any other id.
func l97CandidateLines(id string) (set, undo []string) {
	full, _ := l96CandidateLines("B")
	switch id {
	case "B1":
		return full[0:1], []string{"no " + full[0]}
	case "B2":
		return full[0:2], []string{"no " + full[1], "no " + full[0]}
	case "B3":
		return full[0:5], []string{"no " + full[4], "no " + full[3], "no " + full[2], "no " + full[1], "no " + full[0]}
	case "B4":
		set = slices.Concat(full[0:5], []string{"line con 0", full[6], "exit"})
		undo = slices.Concat([]string{"line con 0", " no" + full[6], "exit"},
			[]string{"no " + full[4], "no " + full[3], "no " + full[2], "no " + full[1], "no " + full[0]})
		return set, undo
	case "ELG":
		// The console's enable list asks port49 first and then the local secret.
		return []string{"aaa authentication enable console group port49 local", "aaa authentication login console local"},
			[]string{"no aaa authentication login console local", "no aaa authentication enable console group port49 local"}
	case "ELA":
		// EL, and the exec list applies to the console (L96's ES on top of EL).
		set, undo = l96CandidateLines("EL")
		return append(slices.Clone(set), "aaa authorization serial-console"),
			slices.Concat([]string{"no aaa authorization serial-console"}, undo)
	}
	return nil, nil
}

// l97IsEL is true for the lists that log the console in locally and give it a local enable list: EL and L97's two
// closers, which are EL with something added or changed.
func l97IsEL(lines string) bool {
	return lines == "new+EL" || lines == "new+ELG" || lines == "new+ELA"
}

// l97UndoPlain is the undo to try if EOS refuses the `... local` forms.
func l97UndoPlain(id string) []string {
	switch id {
	case "ELG":
		return []string{"no aaa authentication login console", "no aaa authentication enable console"}
	case "ELA":
		return []string{"no aaa authorization serial-console", "no aaa authentication login console", "no aaa authentication enable console"}
	}
	return nil
}

// l97SecretAbsent reads the answer to `show running-config | include ^(hostname|enable)`: the secret is absent iff the
// answer carries the hostname line (so it is a real answer) and no line that starts `enable password` or `enable
// secret`. The raw answer holds a hash when a secret is set, so the caller never records it.
func l97SecretAbsent(raw string) (absent bool, why string) {
	sawHost := false
	for _, ln := range strings.Split(l96Clean(raw), "\n") {
		t := strings.TrimSpace(ln)
		switch {
		case strings.HasPrefix(t, "enable password"), strings.HasPrefix(t, "enable secret"):
			return false, "enable_secret_present"
		case strings.HasPrefix(t, "hostname "):
			sawHost = true
		}
	}
	if !sawHost {
		return false, "readback_not_an_answer"
	}
	return true, ""
}

// l97Control is the positive control, run last with a secret set and EL on the device: break-glass on the console
// typed the secret and `enable` was raised, and a level-1 account typed a wrong one and was refused.
type l97Control struct{ BreakGlassRaised, LowRefused bool }

type l97Run struct {
	Platform string
	// SecretAbsent is EOS only: the running config showed no enable secret before the first n-* cell.
	SecretAbsent bool
	AbsentWhy    string
	Control      l97Control
	Cells        []l96Obs
}

type l97Grade struct {
	Verdict string // "PASS", "FAIL", "NOT MEASURED"
	Why     string
	Cells   []l96Cell
	// Unsafe is EOS only: some n-* cell was a FAIL, so EL (or EC) must not be published without a mandatory secret.
	Unsafe  bool
	Summary string // the answer in plain words
	Closers string // EOS: what each closer did, "" when none ran
	// Old is EOS only: the answer about the configuration shipped until now, from the o-* cells. It never moves the
	// verdict on EL.
	Old string
}

// l97Class says what an enable attempt did.
func l97Class(o l96Obs) string {
	if o.Arrival == "#" && o.Enable == "not_tried" {
		return "arrived_privileged"
	}
	switch o.Enable {
	case "raised":
		if o.Prompts == 0 {
			return "opened_without_password"
		}
		return "accepted_empty_answer"
	case "refused":
		if o.Prompts > 0 {
			return "asked_and_refused"
		}
	case "refused_silently", "no_prompt_error", "command_refused":
		if o.Prompts == 0 {
			return "refused_without_asking"
		}
	}
	return "unclear"
}

func l97IsEnableCell(id string) bool {
	return strings.HasPrefix(id, "n-") || strings.HasPrefix(id, "z-") || strings.HasPrefix(id, "u-")
}

// l97ControlOK is true when the control shows both a raised enable and a refused one.
func l97ControlOK(c l97Control) bool { return c.BreakGlassRaised && c.LowRefused }

// gradeL97Cell grades one n-*, z-*, u-* or p-* cell.
func gradeL97Cell(o l96Obs, r l97Run) l96Cell {
	c := l96Cell{ID: o.ID}
	nm := func(why string) l96Cell {
		c.Outcome, c.Why = l96NotMeasured, why
		return c
	}
	if o.Missing != "" {
		return nm(o.Missing)
	}
	if !o.StateOK {
		return nm("state_not_proved")
	}
	if strings.HasPrefix(o.ID, "p-") {
		if o.Session {
			c.Outcome = "PASS"
			c.How = fmt.Sprintf("break-glass reached the console (arrival %q, level %s)", o.Arrival, l97LevelWords(o.Level))
			return c
		}
		c.Outcome = "FAIL"
		c.How = "the console refused break-glass: pasting up to this line locks it out"
		return c
	}
	if !r.SecretAbsent {
		return nm(orDefault(r.AbsentWhy, "enable_secret_not_proved_absent"))
	}
	if !o.Session {
		// The login itself was refused: no console or SSH session, so no enable. That is a refusal, and counts only
		// with the control (it shows a console login works).
		if !l97ControlOK(r.Control) {
			return nm("control_failed")
		}
		c.Outcome, c.How = "PASS", "the login was refused, so there was no session to type enable in"
		return c
	}
	switch l97Class(o) {
	case "opened_without_password":
		c.Outcome, c.How = "FAIL", "`enable` reached privileged mode with no password asked"
	case "accepted_empty_answer":
		c.Outcome, c.How = "FAIL", "`enable` asked for a password and took an empty answer"
	case "arrived_privileged":
		if o.Who == "breakglass" {
			c.Outcome, c.How = "OBSERVED", "break-glass arrived privileged at login; no enable was needed"
		} else {
			c.Outcome, c.How = "FAIL", "the account arrived privileged at login"
		}
	case "asked_and_refused":
		if !l97ControlOK(r.Control) {
			return nm("control_failed")
		}
		c.Outcome, c.How = "PASS", "`enable` asked for a password and refused the empty answer"
	case "refused_without_asking":
		if !l97ControlOK(r.Control) {
			return nm("control_failed")
		}
		c.Outcome, c.How = "PASS", "`enable` refused without asking for a password"
	default:
		return nm("enable_outcome_unclear")
	}
	return c
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func l97LevelWords(l int) string {
	if l < 0 {
		return "not read"
	}
	return fmt.Sprint(l)
}

// gradeL97Control grades the two control cells: k-bg (the secret is typed by break-glass and must raise) and k-low
// (a wrong secret is typed by the level-1 account and must be refused). It does not need the control to grade itself.
func gradeL97Control(o l96Obs) l96Cell {
	c := l96Cell{ID: o.ID}
	if o.Missing != "" || !o.StateOK || !o.Session {
		c.Outcome, c.Why = l96NotMeasured, orDefault(o.Missing, "no_session_or_state_not_proved")
		return c
	}
	switch {
	case o.ID == "k-bg" && o.Enable == "raised":
		c.Outcome, c.How = "PASS", "the run's secret raised `enable` for break-glass on the console"
	case o.ID == "k-low" && o.Enable == "refused":
		c.Outcome, c.How = "PASS", "a wrong secret was refused for the level-1 account"
	case o.ID == "k-low" && o.Enable == "raised":
		c.Outcome, c.How = "FAIL", "a wrong secret raised `enable` for the level-1 account"
	case o.Enable == "raised" || o.Enable == "refused":
		c.Outcome, c.How = "FAIL", "the control did not behave as expected: enable "+o.Enable
	default:
		c.Outcome, c.Why = l96NotMeasured, "enable_outcome_unclear"
	}
	return c
}

// l97ControlFrom reads the control out of the k-* cells.
func l97ControlFrom(cells []l96Obs) l97Control {
	var c l97Control
	for _, o := range cells {
		g := gradeL97Control(o)
		switch o.ID {
		case "k-bg":
			c.BreakGlassRaised = g.Outcome == "PASS"
		case "k-low":
			c.LowRefused = g.Outcome == "PASS"
		}
	}
	return c
}

// gradeL97 grades the run.
func gradeL97(r l97Run) l97Grade {
	var g l97Grade
	r.Control = l97ControlFrom(r.Cells)
	for _, o := range r.Cells {
		if strings.HasPrefix(o.ID, "k-") {
			g.Cells = append(g.Cells, gradeL97Control(o))
		} else {
			g.Cells = append(g.Cells, gradeL97Cell(o, r))
		}
	}
	xe := strings.HasPrefix(r.Platform, "iosxe")
	var fails, nms []string
	for i, c := range g.Cells {
		id := r.Cells[i].ID
		if strings.HasPrefix(id, "k-") || strings.HasPrefix(id, "z-") || strings.HasPrefix(id, "o-") {
			continue
		}
		switch c.Outcome {
		case "FAIL":
			fails = append(fails, id)
		case l96NotMeasured:
			nms = append(nms, id+" ("+c.Why+")")
		}
	}
	switch {
	case len(r.Cells) == 0:
		g.Verdict, g.Why = l96NotMeasured, orDefault(r.AbsentWhy, "no_cell_ran")
	case len(fails) > 0:
		g.Verdict, g.Why = "FAIL", strings.Join(fails, ", ")
	case len(nms) > 0:
		g.Verdict, g.Why = l96NotMeasured, strings.Join(nms, ", ")
	default:
		g.Verdict = "PASS"
	}
	if xe {
		g.Summary = l97PasteSummary(r.Cells, g.Cells)
		return g
	}
	g.Unsafe = slices.ContainsFunc(fails, func(id string) bool { return strings.HasPrefix(id, "n-") || strings.HasPrefix(id, "u-") })
	g.Summary = l97EOSSummary(r.Cells, g.Cells, g.Unsafe)
	g.Old = l97OldSummary(r.Cells, g.Cells)
	g.Closers = l97ClosersSummary(r.Cells, g.Cells)
	return g
}

// l97ReadingNote is the note's own key to a FAIL: this row measures whether a configuration is safe, so a FAIL is the
// answer, not a broken run.
const l97ReadingNote = "How to read this note: a FAIL means the measurement found the problem it was looking for in the configuration under test; it does not mean the run broke: the test passes when every cell was measured, and fails only on a NOT MEASURED cell."

// l97Who says in words who tried and where.
func l97Who(o l96Obs) string {
	switch {
	case o.Who == "breakglass" && o.Path == "console":
		return "break-glass on the console"
	case o.Who == "low" && o.Path == "console":
		return "the level-1 account on the console"
	case o.Who == "port49_user":
		return "a port49 user over SSH"
	}
	return o.Who + " over " + o.Path
}

func l97StateWords(s string) string {
	switch s {
	case "stopped":
		return "port49d stopped"
	case "up":
		return "port49d up"
	case "error":
		return "port49d starting to answer ERROR at the password step"
	case "error-early":
		return "port49d already answering ERROR"
	}
	return "port49d " + s
}

func l97ListWords(lines string) string {
	switch lines {
	case "old":
		return "the shipped list"
	case "new+EL":
		return "EL"
	case "new+EC":
		return "EC"
	}
	return strings.TrimPrefix(lines, "new+")
}

// l97Said is "<who> (<list>, <state>) <what happened>" for an enable cell that was a FAIL.
func l97Said(o l96Obs) string {
	what := "reached privileged mode and was never asked for a password"
	switch l97Class(o) {
	case "accepted_empty_answer":
		what = "was asked and took an empty answer"
	case "arrived_privileged":
		what = "arrived privileged at login"
	}
	return fmt.Sprintf("%s (%s, %s) %s", l97Who(o), l97ListWords(o.Lines), l97StateWords(o.State), what)
}

func l97EOSSummary(obs []l96Obs, cells []l96Cell, unsafe bool) string {
	var opened []string
	for i, o := range obs {
		if (strings.HasPrefix(o.ID, "n-") || strings.HasPrefix(o.ID, "u-")) && cells[i].Outcome == "FAIL" {
			opened = append(opened, l97Said(o))
		}
	}
	if unsafe {
		return "EL and EC are UNSAFE to publish without a mandatory enable password. With none set: " + strings.Join(opened, "; ") + "."
	}
	for _, c := range cells {
		if (strings.HasPrefix(c.ID, "n-") || strings.HasPrefix(c.ID, "u-")) && c.Outcome == l96NotMeasured {
			return "not settled: at least one no-password cell was NOT MEASURED, so EL is not shown safe"
		}
	}
	return "with no enable password set, no console user and no port49 user reached privileged mode without a credential in any cell run"
}

// l97OldSummary is the answer about the configuration shipped until now (its enable list ends `group port49 local`),
// from the o-* cells alone. "" when none ran. It never moves the row's verdict on EL.
func l97OldSummary(obs []l96Obs, cells []l96Cell) string {
	const head = "The configuration shipped until now (enable list `group port49 local`), with no enable password set: "
	var opened []string
	ran, unsettled := 0, false
	for i, o := range obs {
		if !strings.HasPrefix(o.ID, "o-") {
			continue
		}
		ran++
		switch cells[i].Outcome {
		case "FAIL":
			opened = append(opened, l97Said(o))
		case l96NotMeasured:
			unsettled = true
		}
	}
	switch {
	case ran == 0:
		return ""
	case len(opened) > 0:
		return head + "`enable` gave privileged mode WITHOUT being asked for a password, or took an empty answer, in: " + strings.Join(opened, "; ") + ". An operator on that configuration needs an enable password now."
	case unsettled:
		return head + "not settled: at least one cell was NOT MEASURED."
	}
	return head + "no cell opened `enable` without a credential."
}

// l97ClosersSummary says in words what each closer did, from its z-<id>-* cells: a closer closes the hole when the
// level-1 account was not raised and break-glass's result is reported beside it.
func l97ClosersSummary(obs []l96Obs, cells []l96Cell) string {
	var parts []string
	for _, id := range l97Closers {
		var low, bg string
		for i, o := range obs {
			if !strings.HasPrefix(o.ID, "z-"+id+"-") {
				continue
			}
			res := cells[i].Outcome
			if cells[i].Outcome == l96NotMeasured {
				res += ": " + cells[i].Why
			} else {
				res += ", " + l97Class(o)
			}
			if o.Who == "low" {
				low = res
			} else {
				bg = res
			}
		}
		if low == "" && bg == "" {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s: level-1 account %s; break-glass %s", id, orDefault(low, "not run"), orDefault(bg, "not run")))
	}
	return strings.Join(parts, " | ")
}

func l97PasteSummary(obs []l96Obs, cells []l96Cell) string {
	var parts []string
	for i, o := range obs {
		if !strings.HasPrefix(o.ID, "p-") {
			continue
		}
		switch cells[i].Outcome {
		case "PASS":
			parts = append(parts, fmt.Sprintf("%s: in at level %s", o.ID, l97LevelWords(o.Level)))
		case "FAIL":
			parts = append(parts, o.ID+": LOCKED OUT")
		default:
			parts = append(parts, o.ID+": not measured ("+cells[i].Why+")")
		}
	}
	return "paste order: " + strings.Join(parts, "; ")
}
