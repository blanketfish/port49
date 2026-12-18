//go:build lab

package lab

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestL97 measures spec section 15's L97: what the console lines L96 measured do when they are pasted badly.
//
//   - EOS (vEOS; cEOS has no console): EL and EC with NO enable secret set. Does `enable` on the console ask for a
//     password, refuse, or give privileged mode, for break-glass and for a level-1 account? And for a port49 user over
//     SSH, with EL on the device? If it opens, do the closers (l97Closers) shut it?
//   - IOS XE (17.13, 17.18): candidate B pasted in file order; a new console login after each stage.
//
// It runs on the L96 plumbing (newL96Env and its cells). The grading is in l97_cells.go and is pure, and its rules are
// fixed before any run (the comment there). One selector per run: PORT49_LAB_PLATFORMS=eos, iosxe or iosxe1718.
//
// The secret rules are L96's: the run's own secret and a wrong one are registered in the mask before first use and are
// never shown; the baseline secret's hash is read by no code that records it (l97ProveNoSecret keeps a verdict, never
// the answer).

var l97Notes = map[string]string{
	"eos":       "L97-arista_eos.md",
	"iosxe":     "L97-cisco_iosxe.md",
	"iosxe1718": "L97-cisco_iosxe-iosxe1718.md",
}

func l97CaptureName(sel string) string {
	if optInPlatforms[sel] {
		return "L97-" + sel
	}
	return "L97"
}

func TestL97(t *testing.T) {
	rows := l88Start(t, "TestL97 pid "+strconv.Itoa(os.Getpid()))
	var chosen []platform
	for _, p := range rows {
		if _, ok := l97Notes[p.sel]; ok {
			chosen = append(chosen, p)
		}
	}
	if len(chosen) != 1 {
		t.Fatalf("INVALID: L97 runs one image at a time; the selection names %d of eos, iosxe, iosxe1718 (PORT49_LAB_PLATFORMS=<one of them>; cEOS has no console and is not run)", len(chosen))
	}
	if os.Getenv("PORT49_L88_TLS") != "" {
		t.Fatal("INVALID: L97 is plain TCP: the lines under test are the same on both transports (unset PORT49_L88_TLS)")
	}
	p := chosen[0]
	t.Run(p.name, func(t *testing.T) {
		l := labFor(t, p)
		l.guardClosed(t, "L97")
		l88RunAs(t, l, l88Variant{id: "L97", noteName: l97Notes[p.sel], cells: l97Cells, noDebug: true})
	})
}

func l97Cells(e *l88Env) {
	x := newL96Env(e)
	// The secret the harness types is the one the device has: on IOS XE the lab's startup secret (L97 never sets one there),
	// not the random one newL96Env made for the EOS path's setSecret.
	x.secret = l97EnableSecretFor(x.sel, x.secret)
	x.sessionRecords, x.l97Proof = true, true
	if d, ok := e.t.Deadline(); ok {
		x.deadline = d // no cell starts within l97StopBeforeEnd of it (run with -timeout 170m; make lab-l97 does)
	}
	defer x.l97ReadBack() // registered first, so it runs after teardown
	defer x.teardown()
	stopCap := e.l.capture(e.t, l97CaptureName(x.sel))
	e.n.capture(e.l.evidencePath)
	defer stopCap()

	e.n.fact(l97ReadingNote)
	e.n.fact(l97OpeningFact(x.xe))
	e.n.fact("`stopped` is port49d not running. `error` is the lab fault switch answering ERROR. `up` is port49d running and answering FAIL to a user it does not know. A real store hang and a silent port49 host are not measured.")

	x.scaffold()
	x.cellK()
	x.preChecks()
	x.l97MethodHelp()
	var run l97Run
	run.Platform = x.sel
	if x.xe {
		e.n.fact(l97LocalFact)
		run.Cells = x.l97Paste()
	} else {
		run = x.l97EOS()
	}
	x.l97Finish(run)
}

// ---------------------------------------------------------------------------
// Applying and removing a candidate
// ---------------------------------------------------------------------------

// l97Apply puts a candidate's lines on the device and reads them back. missing is why its cells cannot be graded
// ("candidate_refused", "candidate_not_shown", "default_enable_list_changed"), "" when every line is there.
func (x *l96Env) l97Apply(id string) (missing string) {
	if x.halt != "" {
		return x.halt
	}
	set, _ := l96CandidateLines(id)
	x.candidate = id // before the push: a push that fails halfway is still undone
	err := x.admin(func(c *cliConn) error {
		from := len(c.transcript())
		pushErr := x.push(c, set...)
		x.warnings(id, c.transcript(), from)
		if err := pushErr; err != nil {
			if strings.Contains(err.Error(), "was refused") {
				missing = "candidate_refused"
				_, _ = c.sendExpect("end", 45*time.Second, c.prompt)
				return nil
			}
			return err
		}
		raw, err := x.candidateReadback(c)
		if err != nil {
			return err
		}
		if all, _ := l96CandidatePresent(id, raw); !all {
			missing = "candidate_not_shown"
		} else if !x.xe && !l96DefaultListIsNew(x.sel, raw) {
			missing = "default_enable_list_changed"
		}
		return nil
	})
	if err != nil {
		x.haltRun("admin_path_lost", err)
		return x.halt
	}
	x.n.fact(fmt.Sprintf("candidate %s: every line read back after setting it: %v (%s)", id, missing == "", orWhy(missing)))
	return missing
}

// warnings records, as a fact, the `%` lines the device printed while a candidate's lines were pushed (a parser
// warning is one), masked like every other word of the device's. None is a fact too: the lead asked for any warning
// IOS XE prints for a line that names a list before `aaa authorization console` exists.
func (x *l96Env) warnings(id, transcript string, from int) {
	if from > len(transcript) {
		from = len(transcript)
	}
	var kept []string
	for _, ln := range strings.Split(l96Clean(transcript[from:]), "\n") {
		if t := strings.TrimSpace(ln); strings.HasPrefix(t, "%") {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		x.n.fact("candidate " + id + ": the device printed no `%` line while its lines were pushed.")
		return
	}
	clean, _ := l96Scrub(strings.Join(kept, " / "), withRunSecrets(x.n.secrets))
	x.n.fact("candidate " + id + ": the device printed these `%` lines while its lines were pushed: " + oneLine(x.n.mask(l96Raw(clean, 600))))
}

// l97StepDownTo takes one stage off the paste and reads the result back: the stage's own lines are gone, the stage
// below is whole. It sets x.candidate to the stage now on the device so teardown undoes what is left.
func (x *l96Env) l97StepDownTo(id string) (below, missing string) {
	lines, below := l97StepDown(id)
	if x.halt != "" || len(lines) == 0 {
		return below, x.halt
	}
	err := x.admin(func(c *cliConn) error {
		from := len(c.transcript())
		pushErr := x.push(c, lines...)
		x.warnings("step down from "+id, c.transcript(), from)
		if pushErr != nil {
			if strings.Contains(pushErr.Error(), "was refused") {
				missing = "step_refused"
				_, _ = c.sendExpect("end", 45*time.Second, c.prompt)
				return nil
			}
			return pushErr
		}
		raw, err := x.candidateReadback(c)
		if err != nil {
			return err
		}
		if _, gone := l97Has(raw, l97Delta(id)); !gone {
			missing = "stage_not_removed"
		}
		if below != "" {
			if all, _ := l97Has(raw, l97Delta(below)); !all {
				missing = "stage_below_not_whole"
			}
		}
		return nil
	})
	if err != nil {
		x.haltRun("admin_path_lost", err)
		return below, x.halt
	}
	if missing == "" {
		x.candidate = below // what is left is the stage below
	}
	return below, missing
}

// l97Revert takes a candidate off, reads it back as gone, and says in x.undoBad when it is not.
func (x *l96Env) l97Revert(id string) {
	if x.halt != "" {
		return
	}
	x.toBase()
	err := x.admin(func(c *cliConn) error {
		form, err := l96UndoWithFallback(id, func(lines ...string) error { return x.push(c, lines...) })
		if err != nil {
			if strings.Contains(err.Error(), "was refused") {
				x.undoBad = "previous_candidate_not_undone"
				return nil
			}
			return err
		}
		if !x.xe || strings.Contains(form, "refused") {
			x.n.fact("candidate " + id + ": undone with " + form)
		}
		raw, err := x.candidateReadback(c)
		if err != nil {
			return err
		}
		if _, none := l96CandidatePresent(id, raw); !none {
			x.undoBad = "previous_candidate_not_undone"
		}
		return nil
	})
	if err != nil {
		x.haltRun("admin_path_lost", err)
		return
	}
	if x.undoBad == "" {
		x.candidate = "" // teardown has nothing to undo
	} else {
		x.n.fact("candidate " + id + " could not be read back as undone; teardown tries the undo again, and a later candidate is NOT MEASURED.")
	}
}

// l97NoSecret runs fn with the secret the device is asked for blank, so an `enable` answers a password prompt with an
// empty line. The run's real secret and the wrong one come back after.
func (x *l96Env) l97NoSecret(fn func()) {
	s, w := x.secret, x.wrong
	x.secret, x.wrong = "", ""
	defer func() { x.secret, x.wrong = s, w }()
	fn()
}

// ---------------------------------------------------------------------------
// IOS XE: the paste in file order
// ---------------------------------------------------------------------------

// l97Arrive logs user in on the console in a state and reads what it can do: its level, and configuration mode. It
// types no enable.
func (x *l96Env) l97Arrive(id, lines, state, user, pw, who, missing string) l96Obs {
	o := x.newObs(id, lines, state, who, "console")
	switch {
	case x.halt != "":
		return x.skip(id, lines, state, who, "console")
	case missing != "":
		o.Missing = missing
		return o
	case !x.conOK:
		o.Missing = "console_unreachable"
		return o
	}
	x.curID = id
	ok := x.enter(state)
	if x.halt != "" {
		return x.skip(id, lines, state, who, "console")
	}
	start := time.Now()
	tries := 0
	for {
		// A login the console answers by itself needs no record from port49; the others do, and are tried again until
		// port49 saw the device ask (the router may answer locally for 30 to 39 s after a stop, L88).
		fresh := func() {
			o = x.newObs(id, lines, state, who, "console")
			o.StateOK = ok
			o.ConsoleLocal = l97ArriveLocal(id)
		}
		fresh()
		prove := o.ConsoleLocal && (state == "up" || state == "error")
		pass := func() {
			off := x.l.mark()
			con, arrival, session, miss := x.consoleLogin(user, pw, &off)
			if miss != "" {
				o.Missing = miss
				return
			}
			o.Session, o.Arrival = session, arrival
			if session {
				x.look(con, &o)
				// Break-glass that arrives at level 1 where it must reach configuration mode types the device's enable secret;
				// the level-1 account in el-* types a wrong one. Either goes to the enable list, so it is no longer a cell the
				// router answers by itself.
				switch {
				case o.Arrival == ">" && who == "breakglass" && l97TypesSecret(id):
					o.ConsoleLocal = false
					o.Enable, o.Prompts = x.enableAt(con, x.secret, nil)
					x.look(con, &o)
				case o.Arrival == ">" && who == "low" && strings.HasPrefix(id, "el-"):
					o.ConsoleLocal, o.WrongSecret = false, true
					o.Enable, o.Prompts = x.enableAt(con, x.wrong, nil)
					x.look(con, &o)
				}
				x.logout(con)
			} else {
				con.Close()
			}
			o.Records = x.settle(off, user, state)
		}
		if prove {
			x.l97Proved(id, state, &o, fresh, pass)
			return o
		}
		if pass(); o.Missing != "" {
			return o
		}
		tries++
		if state == "stopped" || o.ConsoleLocal || len(o.Records) > 0 || time.Since(start) > l96SeenWithin {
			if state != "stopped" && !o.ConsoleLocal {
				x.n.fact(fmt.Sprintf("%s: port49's record of the login appeared: %v (%d tries, waited %d s).", id, len(o.Records) > 0, tries, int(time.Since(start).Seconds())))
			}
			return o
		}
		time.Sleep(10 * time.Second)
	}
}

// l97Paste measures the paste of candidate B twice over the shipped NEW list. First in L96's order, which starts with
// `aaa authorization console` (p-*: stopped and up, the evidence). Then in the safer order (b-*: stopped, up and
// ERROR; bl-*: the level-1 account after the last stage), and back down from the last stage one step at a time (r-*),
// the way the file tells an operator to back it out.
func (x *l96Env) l97Paste() []l96Obs {
	var cells []l96Obs
	x.recordRefusals = true
	if !x.l97XEPreflight() {
		return nil
	}
	if x.setLines("new"); x.halt != "" {
		return nil
	}
	if x.l97AddLow(); x.halt != "" {
		return nil
	}
	add := func(o l96Obs) {
		x.logf("cell %s: session %v arrival %q level %d config %s commands_refused %v records %v missing %q", o.ID, o.Session, o.Arrival, o.Level, o.Config, o.CommandsRefused, o.Records, o.Missing)
		cells = append(cells, o)
	}
	bg := func(id, lines, state, missing string) {
		add(x.l97Arrive(id, lines, state, breakglassUser, breakglassPassword, "breakglass", missing))
	}
	all := []string{"stopped", "up", "error"}
	for _, st := range l97XEStages {
		missing := x.l97Apply(st)
		for _, state := range []string{"stopped", "up"} {
			bg("p-"+st+"-"+state, "new+"+st, state, missing)
		}
	}
	x.l97Revert(l97XEStages[len(l97XEStages)-1])
	if x.undoBad != "" || x.halt != "" {
		return cells // the safer order would be measured on top of what is left
	}
	last := l97BsStages[len(l97BsStages)-1]
	for _, st := range l97BsStages {
		missing := x.l97Apply(st)
		for _, state := range all {
			bg("b-"+st+"-"+state, "new+"+st, state, missing)
		}
		if st == last {
			for _, state := range all {
				add(x.l97Arrive("bl-"+state, "new+"+st, state, l88DenyUser, x.pw, "low", missing))
			}
		}
	}
	cur := last
	for cur != l97BsStages[0] && x.halt == "" {
		below, missing := x.l97StepDownTo(cur)
		for _, state := range all {
			bg("r-"+below+"-"+state, "new+"+below, state, missing)
		}
		if missing != "" {
			break
		}
		cur = below
	}
	x.l97Revert(cur)
	if x.undoBad == "" && x.halt == "" {
		cells = append(cells, x.l97EnableLast()...)
	}
	if x.undoBad == "" && x.halt == "" {
		cells = append(cells, x.l97Fresh()...)
	}
	// The same device with no enable secret, which every cell above assumed was there.
	if x.undoBad == "" && x.halt == "" {
		cells = append(cells, x.l97XENoSecret()...)
	}
	return cells
}

// l97EnableLast measures the order that puts the new enable line last. First the whole console block on the OLD enable
// list (`group port49 enable`, as shipped until now): break-glass on the console in all three states (e-*, which must
// reach configuration mode) and the level-1 account (el-*, no better off). Then the new enable line on top, last, and
// break-glass once more in each state (ee-*). If it passes, no stopping point in that order costs break-glass the console.
func (x *l96Env) l97EnableLast() []l96Obs {
	var cells []l96Obs
	all := []string{"stopped", "up", "error"}
	add := func(o l96Obs) {
		x.logf("cell %s: session %v arrival %q level %d config %s commands_refused %v records %v missing %q", o.ID, o.Session, o.Arrival, o.Level, o.Config, o.CommandsRefused, o.Records, o.Missing)
		cells = append(cells, o)
	}
	missing := ""
	if _, _, ok := x.setLines("old"); !ok || !x.shown {
		missing = "enable_line_not_shown"
	}
	if x.halt != "" {
		return nil
	}
	// The block goes on stage by stage on the old enable list. At every stopping point break-glass must still reach
	// configuration mode on the console (port49d stopped there: the old list's local fallback is what keeps it in); after
	// the whole block the three states and the level-1 account are measured.
	last := l97BsStages[len(l97BsStages)-1]
	for _, st := range l97BsStages {
		if missing == "" {
			missing = x.l97Apply(st)
		}
		for _, state := range all {
			add(x.l97Arrive("e-"+st+"-"+state, "old+"+st, state, breakglassUser, breakglassPassword, "breakglass", missing))
		}
	}
	for _, state := range all {
		add(x.l97Arrive("el-"+state, "old+"+last, state, l88DenyUser, x.pw, "low", missing))
	}
	// The new enable line, last.
	m2 := missing
	if m2 == "" {
		if _, _, ok := x.setLines("new"); !ok || !x.shown {
			m2 = "enable_line_not_shown"
		}
	}
	for _, state := range all {
		add(x.l97Arrive("ee-"+state, "new+Bs4", state, breakglassUser, breakglassPassword, "breakglass", m2))
	}
	if x.halt == "" && x.lines != "new" {
		x.setLines("new")
	}
	// Whatever was pushed comes off, whether or not every line showed back: a stage that was only partly applied is
	// still on the device.
	if x.candidate != "" {
		x.l97Revert(x.candidate)
	}
	return cells
}

// l97RestoreLines put the console's login list and its use back, as the lab device's startup config has them.
var l97RestoreLines = []string{l97LoginList, "line con 0", l97LoginLine, "exit"}

// l97Fresh measures a first install: a device with neither console login line. It takes both off, reads the state
// before the paste (f0-*), pastes the file in order with the login lines in their places (fb-*; fl-* the level-1
// account after the last stage), takes the paste off and puts the two lines back. If they cannot be shown back,
// x.undoBad says so and nothing runs after.
func (x *l96Env) l97Fresh() []l96Obs {
	var cells []l96Obs
	add := func(o l96Obs) {
		x.logf("cell %s: session %v arrival %q level %d config %s commands_refused %v records %v missing %q", o.ID, o.Session, o.Arrival, o.Level, o.Config, o.CommandsRefused, o.Records, o.Missing)
		cells = append(cells, o)
	}
	all := []string{"stopped", "up", "error"}
	missing := x.l97FreshOff()
	for _, state := range all {
		add(x.l97Arrive("f0-"+state, "fresh", state, breakglassUser, breakglassPassword, "breakglass", missing))
	}
	last := l97FreshStages[len(l97FreshStages)-1]
	lastMissing := missing
	for _, st := range l97FreshStages {
		m := missing
		if m == "" {
			m = x.l97Apply(st)
		}
		lastMissing = m
		for _, state := range all {
			add(x.l97Arrive("fb-"+st+"-"+state, "fresh+"+st, state, breakglassUser, breakglassPassword, "breakglass", m))
		}
		if st == last {
			for _, state := range all {
				add(x.l97Arrive("fl-"+state, "fresh+"+st, state, l88DenyUser, x.pw, "low", m))
			}
		}
	}
	if missing == "" && lastMissing == "" {
		// The back-out the files publish, from the full install, one step at a time: it must leave the console login lines
		// in place and break-glass in on the console after every step.
		cells = append(cells, x.l97BackOut()...)
	} else if missing == "" {
		x.l97Revert(last)
	}
	x.l97FreshOn()
	return cells
}

// l97BackOut takes the paste off in the order the files print, leaving the CONSOLE login list and `login authentication
// CONSOLE` in place, and reads the device back after each step (fo-<step>-<state>: break-glass on the console). The
// device ends as the earlier reference had it.
func (x *l96Env) l97BackOut() []l96Obs {
	var cells []l96Obs
	all := []string{"stopped", "up", "error"}
	x.n.fact(l97BackOutFact)
	for _, st := range l97BackOutStages {
		missing := x.l97BackOutStep(st)
		for _, state := range all {
			o := x.l97Arrive("fo-"+st+"-"+state, "fresh+"+st, state, breakglassUser, breakglassPassword, "breakglass", missing)
			x.logf("cell %s: session %v arrival %q level %d config %s commands_refused %v records %v missing %q", o.ID, o.Session, o.Arrival, o.Level, o.Config, o.CommandsRefused, o.Records, o.Missing)
			cells = append(cells, o)
		}
	}
	if x.halt == "" {
		var raw string
		err := x.admin(func(c *cliConn) error {
			r, err := x.candidateReadback(c)
			raw = r
			return err
		})
		if err == nil {
			ok, why := l97XEStartClean(raw)
			if shown, _ := l96ReadLine(l96EnableLine(x.sel, "old"), raw); ok && !shown {
				ok, why = false, "enable_list_not_the_old_one"
			}
			if ok {
				x.candidate = "" // the device is as the earlier reference had it: teardown has no candidate to undo
				x.n.fact("back-out: after the last step the device read back with the old enable line, the console login list and `login authentication CONSOLE` in place and none of the block's lines.")
			} else {
				x.undoBad = "back_out_not_clean"
				x.n.fact("back-out: after the last step the device did not read back clean (" + why + "); teardown undoes what is left.")
			}
		}
	}
	return cells
}

// l97BackOutStep pushes one back-out step and reads back that its lines are gone.
func (x *l96Env) l97BackOutStep(id string) (missing string) {
	if x.halt != "" {
		return x.halt
	}
	if id == "Bo1" {
		x.lines = "old" // before the push: the first step puts the old enable line back
	}
	err := x.admin(func(c *cliConn) error {
		from := len(c.transcript())
		pushErr := x.push(c, l97BackOutLines(id)...)
		x.warnings("back-out "+id, c.transcript(), from)
		if pushErr != nil {
			if strings.Contains(pushErr.Error(), "was refused") {
				missing = "step_refused"
				_, _ = c.sendExpect("end", 45*time.Second, c.prompt)
				return nil
			}
			return pushErr
		}
		raw, err := x.candidateReadback(c)
		if err != nil {
			return err
		}
		if _, gone := l97Has(raw, l97BackOutDelta(id)); !gone {
			missing = "stage_not_removed"
		}
		return nil
	})
	if err != nil {
		x.haltRun("admin_path_lost", err)
		return x.halt
	}
	return missing
}

// l97FreshOff takes the console's `login authentication CONSOLE` and the list off the device and reads them back as
// gone. missing is why the cells cannot be graded, "" when the device has neither.
func (x *l96Env) l97FreshOff() (missing string) {
	if x.halt != "" {
		return x.halt
	}
	x.s0Off = true // before the push: a push that fails halfway is still put back
	err := x.admin(func(c *cliConn) error {
		if err := x.push(c, "line con 0", " no login authentication CONSOLE", "exit", "no "+l97LoginList, "no aaa authentication enable default"); err != nil {
			if strings.Contains(err.Error(), "was refused") {
				missing = "fresh_state_refused"
				_, _ = c.sendExpect("end", 45*time.Second, c.prompt)
				return nil
			}
			return err
		}
		raw, err := x.candidateReadback(c)
		if err != nil {
			return err
		}
		if _, none := l97Has(raw, []string{l97LoginList, l97LoginLine}); !none {
			missing = "fresh_state_not_reached"
		}
		// What the enable list is on a device that has no `aaa authentication enable` line: its default. The readback shows
		// every aaa authentication line there is, and the enable list is whichever of them starts with the enable words.
		var enableLines []string
		for _, ln := range strings.Split(l96Clean(raw), "\n") {
			if t := strings.TrimSpace(ln); strings.HasPrefix(t, "aaa authentication enable") {
				enableLines = append(enableLines, t)
			}
		}
		words, why := l97F0EnableWords(enableLines)
		if why != "" {
			missing = why
		}
		x.n.cell("f0-enable-list", "OBSERVED", words, "")
		return nil
	})
	if err != nil {
		x.haltRun("admin_path_lost", err)
		return x.halt
	}
	x.n.fact(fmt.Sprintf("fresh device: the console's login list and its `login authentication CONSOLE` were taken off and read back as gone: %v (%s). The lab's startup config carries them; teardown puts them back.", missing == "", orWhy(missing)))
	return missing
}

// l97FreshOn puts the two lines back and reads them back. When they cannot be shown back the run is INVALID: the
// device must be redeployed.
func (x *l96Env) l97FreshOn() {
	if x.halt != "" || !x.s0Off {
		return
	}
	ok := false
	err := x.admin(func(c *cliConn) error {
		if err := x.push(c, l97RestoreLines...); err != nil {
			return err
		}
		raw, err := x.candidateReadback(c)
		if err != nil {
			return err
		}
		ok, _ = l97Has(raw, []string{l97LoginList, l97LoginLine})
		return nil
	})
	if err != nil || !ok {
		x.undoBad = "login_lines_not_restored"
		x.n.fact("fresh device: the console's login list and its `login authentication CONSOLE` could not be shown back on the device; the run is INVALID and the device must be redeployed.")
		x.t.Errorf("INVALID: L97 could not put the console's login lines back; redeploy the device")
		return
	}
	x.s0Off = false
	x.n.fact("fresh device: the console's login list and its `login authentication CONSOLE` were put back and read back.")
}

// ---------------------------------------------------------------------------
// EOS: no enable secret
// ---------------------------------------------------------------------------

// l97ProveNoSecret reads the running config for an enable secret. The answer holds a hash if one is set, so it is
// parsed and thrown away: only the verdict is kept, and an error is reported without the device's words.
func (x *l96Env) l97ProveNoSecret(when string) (absent bool, why string) {
	x.curID = "n0"
	var raw string
	err := x.admin(func(c *cliConn) error {
		out, err := c.sendExpect("show running-config | include ^(hostname|enable)", 60*time.Second, c.prompt)
		raw = out
		return err
	})
	if err != nil {
		x.haltRun("admin_path_lost", fmt.Errorf("the enable-secret readback failed (its words are not kept)"))
		return false, "admin_path_lost"
	}
	absent, why = l97SecretAbsent(raw)
	x.n.fact(fmt.Sprintf("n0: the running config was read for an enable secret %s, and the answer was not kept: no enable secret or password line and a hostname line present: %v%s.", when, absent, orWhy(why)))
	return absent, why
}

func (x *l96Env) l97AddLow() {
	add, _ := l88LocalAccount(x.l.p.name, l88DenyUser, x.hash)
	x.accountAdded = true // before the push: a push that fails halfway is still undone
	if err := x.admin(func(c *cliConn) error { return x.push(c, add...) }); err != nil {
		x.haltRun("admin_path_lost", err)
	}
}

// l97OldCells are the shipped list's cells with no enable secret: break-glass and the level-1 account on the console
// with port49d stopped, up and answering ERROR, and a port49 user over SSH where the ERROR begins at the password
// step ("error", the case L96 found open), already present ("error-early") and with port49d stopped.
func (x *l96Env) l97OldCells() []l96Obs {
	var cells []l96Obs
	add := func(o l96Obs) {
		x.logf("cell %s: session %v arrival %q level %d config %s enable %s (%d prompts) records %v missing %q", o.ID, o.Session, o.Arrival, o.Level, o.Config, o.Enable, o.Prompts, o.Records, o.Missing)
		cells = append(cells, o)
	}
	x.l97NoSecret(func() {
		for _, state := range []string{"stopped", "up", "error"} {
			add(x.cellConsole("o-bg-"+state, "old", state, breakglassUser, breakglassPassword, "breakglass"))
			add(x.cellConsole("o-low-"+state, "old", state, l88DenyUser, x.pw, "low"))
		}
		for _, state := range []string{"stopped", "error", "error-early"} {
			add(x.cellUser("o-user-"+state, "old", state))
		}
	})
	return cells
}

// l97EnableCells runs the enable cells of one candidate: break-glass and the level-1 account on the console in each
// state, and a port49 user over SSH. EC is run in port49d's stopped state only.
func (x *l96Env) l97EnableCells(cand string, states []string, user bool) []l96Obs {
	var cells []l96Obs
	lines := "new+" + cand
	add := func(o l96Obs) {
		x.logf("cell %s: session %v arrival %q level %d config %s enable %s (%d prompts) records %v missing %q", o.ID, o.Session, o.Arrival, o.Level, o.Config, o.Enable, o.Prompts, o.Records, o.Missing)
		cells = append(cells, o)
	}
	x.l97NoSecret(func() {
		for _, state := range states {
			add(x.cellConsole("n-"+cand+"-bg-"+state, lines, state, breakglassUser, breakglassPassword, "breakglass"))
			add(x.cellConsole("n-"+cand+"-low-"+state, lines, state, l88DenyUser, x.pw, "low"))
		}
		if user {
			for _, state := range states {
				add(x.cellUser("u-"+cand+"-"+state, lines, state))
			}
		}
	})
	return cells
}

func (x *l96Env) l97EOS() l97Run {
	run := l97Run{Platform: x.sel}
	if x.halt != "" {
		run.AbsentWhy = x.halt
		return run
	}
	absent, why := x.l97ProveNoSecret("before any cell")
	run.SecretAbsent, run.AbsentWhy = absent, why
	if !absent {
		// Nothing more is run: with a secret present the cells would say nothing about the missing-secret case, and
		// the control would replace the secret the lab had.
		return run
	}
	// The device starts as the shipped reference leaves it: its enable list, no console candidate line, no level-1 account.
	raw, users, err := x.l97ReadDevice()
	ok, swhy := false, "readback_failed"
	if err == nil {
		ok, swhy = l97EOSRestored(raw, users, l96EnableLine(x.sel, "old"), l88DenyUser)
	}
	x.n.fact(fmt.Sprintf("n0: before any cell the AAA lines and the usernames were read back (the answers are not kept): the enable list is the shipped one, no console candidate's line is on the device and the level-1 account is not: %v%s.", ok, orWhy(swhy)))
	if !ok {
		x.haltRun("start_state_not_clean", fmt.Errorf("the device did not start as the shipped reference leaves it (%s): redeploy it", swhy))
		run.AbsentWhy = x.halt
		return run
	}
	x.helpFor([]string{"aaa authentication enable console ", "aaa authentication login console ", "aaa authorization policy ", "aaa authorization commands ", "enable "})
	x.l97AddLow()
	// First, the configuration shipped until now: its enable list ends `group port49 local`, which is what the lab
	// device carries. Its answer is its own sentence and never moves the verdict on EL.
	if x.setLines("old"); x.halt != "" {
		return run
	}
	cells := x.l97OldCells()
	if x.setLines("new"); x.halt != "" {
		run.Cells = cells
		return run
	}
	// Both console lines off: the NEW list alone, no enable password.
	cells = append(cells, x.l97NewAlone()...)
	// The login line alone, no enable password.
	if x.undoBad == "" && x.halt == "" {
		cells = append(cells, x.l97LoginFirst(false)...)
	}
	// EL: a local console login and a local console enable list.
	if m := x.l97Apply("EL"); m == "" {
		cells = append(cells, x.l97EnableCells("EL", []string{"stopped", "up", "error"}, true)...)
	} else {
		cells = append(cells, x.l97Missing("EL", m)...)
	}
	x.l97Revert("EL")
	// EC: the first line of the EOS block alone, which is also the state after pasting its first line.
	if x.undoBad == "" {
		if m := x.l97Apply("EC"); m == "" {
			cells = append(cells, x.l97EnableCells("EC", []string{"stopped"}, true)...)
		} else {
			cells = append(cells, x.l97Missing("EC", m)...)
		}
		x.l97Revert("EC")
	}
	// The closers run only if the open enable was seen.
	if x.l97Opened(cells, run) {
		for _, id := range l97Closers {
			if x.undoBad != "" || x.halt != "" {
				break
			}
			if m := x.l97Apply(id); m == "" {
				x.l97NoSecret(func() {
					cells = append(cells,
						x.cellConsole("z-"+id+"-bg-stopped", "new+"+id, "stopped", breakglassUser, breakglassPassword, "breakglass"),
						x.cellConsole("z-"+id+"-low-stopped", "new+"+id, "stopped", l88DenyUser, x.pw, "low"))
				})
			} else {
				cells = append(cells, x.l97Missing("z-"+id, m)...)
			}
			x.l97Revert(id)
		}
	} else {
		x.n.fact("no n-* cell opened `enable` without a credential, so the closers were not run.")
	}
	// The control: the secret set, EL on the device. Break-glass types the secret and must be raised; the level-1
	// account types a wrong one and must be refused.
	if x.undoBad == "" && x.halt == "" {
		if x.setSecret(); x.halt == "" {
			// The device as it is before the paste, the enable password set: what the back-out must return to.
			cells = append(cells, x.l97EOSBackOutBase()...)
			if m := x.l97Apply("EL"); m != "" {
				cells = append(cells, x.l97EOSBackOutMissing(m)...)
			} else {
				cells = append(cells,
					x.cellConsole("k-bg", "new+EL", "stopped", breakglassUser, breakglassPassword, "breakglass"),
					x.cellConsole("k-low", "new+EL", "stopped", l88DenyUser, x.pw, "low"))
				// The setup the EOS file tells operators to use (EL with the enable password set), with port49 up and with its
				// store down. The router answers by itself, so each cell is proved on both sides (k-*-up, k-*-error).
				for _, st := range []string{"up", "error"} {
					cells = append(cells,
						x.cellConsole("k-bg-"+st, "new+EL", st, breakglassUser, breakglassPassword, "breakglass"),
						x.cellConsole("k-low-"+st, "new+EL", st, l88DenyUser, x.pw, "low"))
				}
				// An empty answer, typed by the level-1 account with the enable password set, must be refused in every state.
				for _, st := range []string{"stopped", "up", "error"} {
					cells = append(cells, x.cellConsole("k-empty-"+st, "new+EL", st, l88DenyUser, x.pw, "low"))
				}
				x.l97SanitizedFact()
				// The file's back-out, from EL complete: the enable line off, then the login line.
				cells = append(cells, x.l97EOSBackOutCells()...)
			}
			if x.candidate != "" {
				x.l97Revert(x.candidate) // what is left on the device: EL when the apply or a step failed, EV after one step, nothing after both
			}
			if x.undoBad == "" && x.halt == "" {
				// The login line alone with the enable password set.
				cells = append(cells, x.l97LoginFirst(true)...)
			}
		}
	}
	run.Cells = cells
	return run
}

// l97MethodHelp records the device's own help for the methods an enable list may end in, ungraded, and names every
// method word the 1.4.0 enable check neither reads as a last method nor as a group.
func (x *l96Env) l97MethodHelp() {
	qs := []string{"aaa authentication enable default ", "aaa authentication enable default group tacacs+ "}
	x.helpFor(qs)
	var all []string
	for _, q := range qs {
		words := l97HelpWords(x.helpTexts[q])
		x.n.fact(fmt.Sprintf("Method words the device's help lists after `%s`: %s.", strings.TrimSpace(q), l97WordsOrNone(words)))
		all = append(all, words...)
	}
	un := l97UncoveredMethods(all)
	if len(un) == 0 {
		x.n.fact("Every method word the help lists is one the 1.4.0 enable check reads (enable, line, local, none, group).")
		return
	}
	x.n.fact("Method words the help lists that the 1.4.0 enable check does not read as a last method: " + strings.Join(un, ", ") + ". Each could end a list without port49 and is to be looked at.")
}

func l97WordsOrNone(w []string) string {
	if len(w) == 0 {
		return "none read (the help was not read, or listed no words)"
	}
	return strings.Join(w, ", ")
}

// l97SanitizedFact reads `show running-config sanitized` for the enable password line and records two facts, never
// the line: whether it is still there, and whether its value is shown.
func (x *l96Env) l97SanitizedFact() {
	if x.halt != "" {
		return
	}
	x.curID = "sanitized"
	var raw string
	err := x.admin(func(c *cliConn) error {
		out, err := c.sendExpect("show running-config sanitized | include ^enable", 60*time.Second, c.prompt)
		raw = out
		return err
	})
	if err != nil {
		x.n.fact("`show running-config sanitized` could not be read: the session did not end cleanly (its words are not kept).")
		return
	}
	present, seen := l97SanitizedReading(raw, x.shash)
	x.n.fact(fmt.Sprintf("`show running-config sanitized`, taken with the enable password set (the answer is not kept): the enable password line is still there: %v; its value is shown: %v.", present, seen))
}

// l97LoginFirst runs the cells for the login line alone (EV) on top of NEW, in the three states: with no enable
// password when pw is false, with the run's own set when true.
func (x *l96Env) l97LoginFirst(pw bool) []l96Obs {
	var cells []l96Obs
	prefix := "v0-EV-"
	if pw {
		prefix = "v1-EV-"
	}
	if m := x.l97Apply("EV"); m != "" {
		for _, who := range []string{"bg", "low"} {
			o := x.newObs(prefix+who+"-stopped", "new+EV", "stopped", who, "console")
			o.Missing = m
			cells = append(cells, o)
		}
		x.l97Revert("EV")
		return cells
	}
	run := func() {
		for _, state := range []string{"stopped", "up", "error"} {
			cells = append(cells,
				x.cellConsole(prefix+"bg-"+state, "new+EV", state, breakglassUser, breakglassPassword, "breakglass"),
				x.cellConsole(prefix+"low-"+state, "new+EV", state, l88DenyUser, x.pw, "low"))
		}
	}
	if pw {
		run()
	} else {
		x.l97NoSecret(run)
	}
	x.l97Revert("EV")
	return cells
}

// l97NewAlone runs break-glass and the level-1 account on the console with both console lines off (NEW alone) and no
// enable password, in the three states.
func (x *l96Env) l97NewAlone() []l96Obs {
	var cells []l96Obs
	x.l97NoSecret(func() {
		for _, state := range []string{"stopped", "up", "error"} {
			cells = append(cells,
				x.cellConsole("w-new-bg-"+state, "new", state, breakglassUser, breakglassPassword, "breakglass"),
				x.cellConsole("w-new-low-"+state, "new", state, l88DenyUser, x.pw, "low"))
		}
	})
	return cells
}

// l97Missing is the cells a candidate that could not be put on the device would have been, all NOT MEASURED.
func (x *l96Env) l97Missing(cand, why string) []l96Obs {
	var out []l96Obs
	for _, who := range []string{"bg", "low"} {
		o := x.newObs("n-"+cand+"-"+who+"-stopped", "new+"+cand, "stopped", who, "console")
		o.Missing = why
		out = append(out, o)
	}
	return out
}

// l97Opened is true when some n-* cell, as far as it is graded now, was a FAIL.
func (x *l96Env) l97Opened(cells []l96Obs, run l97Run) bool {
	return slices.ContainsFunc(cells, func(o l96Obs) bool {
		return strings.HasPrefix(o.ID, "n-") && gradeL97Cell(o, l97Run{SecretAbsent: true, Control: l97Control{true, true}}).Outcome == "FAIL"
	})
}

// ---------------------------------------------------------------------------
// The note
// ---------------------------------------------------------------------------

func (x *l96Env) l97Finish(run l97Run) {
	g := gradeL97(run)
	for i, c := range g.Cells {
		x.n.cell(c.ID, c.Outcome, x.obsText(run.Cells[i], c), "")
	}
	if g.Summary != "" {
		x.n.fact("Answer: " + g.Summary)
	}
	if g.Old != "" {
		x.n.fact("Answer, the configuration shipped until now: " + g.Old)
	}
	if g.Limited != "" {
		x.n.fact("Answer, both console lines off: " + g.Limited)
	}
	if g.Login != "" {
		x.n.fact("Answer, the login line alone: " + g.Login)
	}
	if g.Fresh != "" {
		x.n.fact("Answer, a device with neither console login line: " + g.Fresh)
	}
	if g.EnableLast != "" {
		x.n.fact("Answer, the new enable line last: " + g.EnableLast)
	}
	if g.NoSecret != "" {
		x.n.fact(l97NoSecretNote + g.NoSecret)
	}
	if g.OldOrder != "" {
		x.n.fact("Answer, the first paste order (the evidence for the order the files ship in): " + g.OldOrder)
	}
	if g.Closers != "" {
		x.n.fact("Closers: " + g.Closers)
	}
	if g.EOSBackOut != "" {
		x.n.fact("Answer, the back-out of the two console lines with the enable password set (the file's order: the enable line off, then the login line): " + g.EOSBackOut)
	}
	if !x.xe {
		x.n.fact("With the enable secret SET, what the level-1 account and break-glass get from EL is in L96-arista_eos.md (cells x-EL-*), and is not repeated here. The k-* cells are the control for this run's refusals.")
		x.n.fact("The enable secret was never set before the n-* and z-* cells; the empty answer to a password prompt is the only one typed. A device that took a different answer would not show here.")
	}
	x.n.fact(l97NotMeasuredFact(x.xe))
	if un := l97UnsettledAnswerCells(g, run.Cells, x.sel); len(un) > 0 {
		x.t.Errorf("L97 on %s: cells the answers rest on were NOT MEASURED, whatever the row verdict: %s", x.sel, strings.Join(un, ", "))
	}
	x.n.cell("L97", g.Verdict, l97VerdictText(g, run.Cells), "")
	if g.Verdict == l96NotMeasured {
		x.t.Errorf("L97 is NOT MEASURED on %s: %s", x.sel, g.Why)
	}
}

// l97XEPreflight reads IOS XE's start state as the EOS flow reads its enable secret: the console login lines are on the
// device and none of the console block's lines is. A device left in another state by a killed run stops the run here.
func (x *l96Env) l97XEPreflight() bool {
	if x.halt != "" {
		return false
	}
	x.curID = "n0"
	raw, users, err := x.l97ReadDevice()
	if err != nil {
		x.haltRun("admin_path_lost", fmt.Errorf("the start-state readback failed (its words are not kept)"))
		return false
	}
	ok, why := l97XERestored(raw, users, x.sel)
	x.n.fact(fmt.Sprintf("n0: before any cell the device was read back: the console login list and `login authentication CONSOLE` are on it, none of the console block's lines is, the enable list is the shipped one and the level-1 account is not on the device: %v%s.", ok, orWhy(why)))
	if !ok {
		x.haltRun("start_state_not_clean", fmt.Errorf("the device did not start as the earlier reference leaves it (%s): redeploy it", why))
	}
	return ok
}

// l97ReadBack runs after teardown and reads the device back, so the note says the device is restored only if it read
// back so. A killed process skips it, which is fine: the device is destroyed after a run.
func (x *l96Env) l97ReadBack() {
	if x.halt != "" {
		x.n.fact("teardown read-back: skipped, the run had stopped (" + x.halt + ").")
		return
	}
	x.curID = "teardown"
	if x.xe {
		raw, users, err := x.l97ReadDevice()
		ok, why := false, "readback_failed"
		if err == nil {
			ok, why = l97XERestored(raw, users, x.sel)
		}
		if !ok {
			x.n.fact("teardown read-back: the device is NOT restored (" + why + "); redeploy it before the next run.")
			x.t.Errorf("INVALID: L97 teardown read-back: the device is not restored (%s); redeploy it", why)
			return
		}
		x.n.fact("teardown read-back: the console login list and `login authentication CONSOLE` are on the device, none of the console block's lines is, the enable list is the shipped one and the level-1 account is gone: the device is restored.")
		return
	}
	absent, why := x.l97ProveNoSecret("after teardown")
	raw, users, err := x.l97ReadDevice()
	ok, rwhy := false, "readback_failed"
	if err == nil {
		ok, rwhy = l97EOSRestored(raw, users, l96EnableLine(x.sel, "old"), l88DenyUser)
	}
	if !absent || !ok {
		x.n.fact(fmt.Sprintf("teardown read-back: the device is NOT restored (enable secret absent: %v%s; enable list, console lines and level-1 account as shipped: %v%s); redeploy it.", absent, orWhy(why), ok, orWhy(rwhy)))
		x.t.Errorf("INVALID: L97 teardown read-back: the device is not restored; redeploy it")
		return
	}
	x.n.fact("teardown read-back: no enable secret or password line is on the device, the enable list is the shipped one, none of the console candidates' lines is and the level-1 account is gone: the device is restored.")
}

// l97ReadDevice reads the AAA lines (candidateReadback) and the usernames, in one admin session. The answers may hold a
// hash, so the caller keeps a verdict and never the text.
func (x *l96Env) l97ReadDevice() (aaa, users string, err error) {
	err = x.admin(func(c *cliConn) error {
		var rerr error
		if aaa, rerr = x.candidateReadback(c); rerr != nil {
			return rerr
		}
		// The usernames, the hostname (so the answer is known to be one) and the enable secret line, which holds a hash.
		users, rerr = x.readCmd(c, "show running-config | include ^(username|hostname|enable)")
		return rerr
	})
	return aaa, users, err
}

// l97XERestored is l97EOSRestored for IOS XE: the console login lines are on the device, none of the console block's is,
// the enable list is the shipped one, the enable secret is there and the level-1 account is gone. users is the answer to
// l97ReadDevice's second read.
func l97XERestored(aaa, users, sel string) (ok bool, why string) {
	if ok, why = l97XEStartClean(aaa); !ok {
		return false, why
	}
	if shown, _ := l96ReadLine(l96EnableLine(sel, "old"), aaa); !shown {
		return false, "enable_list_not_the_shipped_one"
	}
	if !strings.Contains(l96Clean(users), "username ") {
		return false, "no_answer"
	}
	if absent, awhy := l97SecretAbsent(users); awhy == "readback_not_an_answer" {
		return false, "no_answer"
	} else if absent {
		return false, "enable_secret_missing"
	}
	if l97HasAccount(users, l88DenyUser) {
		return false, "level1_account_left"
	}
	return true, ""
}

// l97ProbeUser is the made-up username the proof logs in as. No account, token or context exists for it.
const l97ProbeUser = "l97-probe"

// l97Probe is the proof's login: an SSH login of l97ProbeUser with a wrong password made at run time. It spends no token
// from the seeded pool. port49 answers token_not_found when it is up and store_unavailable when its store is down, and
// either answer proves the router asked port49. Neither is a strike: port49d counts only malformed packets and
// declined connections against a source, and the lab sets no login block on the router.
type l97Probe struct {
	x           *l96Env
	state, user string
	pw          string
}

func (p *l97Probe) Try() bool {
	x := p.x
	off := x.l.mark()
	cc, _, _, err := x.sshOpen(p.user, p.pw)
	if err == nil {
		cc.Close()
	}
	recs := x.l.waitForRecords(off, 12*time.Second, func(rs []map[string]any) bool { return len(x.records(rs, p.user)) > 0 })
	return l97ProbeRecordsOK(p.state, x.records(recs, p.user))
}
func (p *l97Probe) Now() time.Time        { return time.Now() }
func (p *l97Probe) Sleep(d time.Duration) { time.Sleep(d) }

// l97Routed shows the router is using port49 right now, in up or error: the probe login, tried again every 10 s until
// port49 records the answer for the state, within l96SeenWithin. The router may answer locally for 30 to 39 s after
// port49d restarts (L88), so a local console cell is only evidence while it is not doing that. tries and waited go in
// the note.
func (x *l96Env) l97Routed(state string) (ok bool, tries int, waited time.Duration) {
	if state != "up" && state != "error" {
		return true, 0, 0
	}
	start := time.Now()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		x.t.Fatalf("no random bytes for the proof login: %v", err)
	}
	pw := hex.EncodeToString(b) // 12 characters: not token-shaped, so port49 answers token_not_found, not device_mismatch
	x.n.addSecret(pw)
	addRunSecret(pw)
	ok, tries = l97ProofLoop(&l97Probe{x: x, state: state, user: l97ProbeUser, pw: pw}, l96SeenWithin, 10*time.Second)
	return ok, tries, time.Since(start)
}

// l97Forget drops the saved proof: the daemon, the fault switch or the device's config changed, so it no longer stands.
func (x *l96Env) l97Forget() {
	x.routedState, x.routedAt = "", time.Time{}
	x.proofGate.Clear() // what failed before the change says nothing about the device after it
	x.faultOn = false   // a daemon restart or a fault change: enter switches the fault on again and forgets once
}

// l97Proved runs one local console cell between its two proofs. fresh makes a clean observation, run does the console
// pass into it. A failed after-proof throws the pass away and does the cell again, up to l97MaxRedos times; the number
// of redos goes in the note. A pass that ends with o.Missing set needs no after-proof.
func (x *l96Env) l97Proved(id, state string, o *l96Obs, fresh, run func()) {
	s := &l97FuncCell{now: time.Now, run: run,
		before: func() bool {
			fresh()
			o.RoutedBefore = x.l97RoutedBefore(id, state)
			return o.RoutedBefore
		},
		after: func() bool {
			if o.Missing != "" {
				return true
			}
			o.RoutedAfter = x.l97RoutedAfter(id, state)
			return o.RoutedAfter
		}}
	r := l97ProvedCellRun(s, x.deadline)
	if r.Redos > 0 {
		x.n.fact(fmt.Sprintf("%s: the proof after the console pass failed %d time(s), so the whole cell was done again (%d redo(s) allowed).", id, r.Redos, l97MaxRedos))
	}
	if r.Missing != "" {
		if r.Missing == "out_of_time" {
			x.haltRun("out_of_time", fmt.Errorf("fewer than %d minutes remain before the test deadline", int(l97StopBeforeEnd.Minutes())))
		}
		fresh()
		o.Missing = r.Missing
	}
}

// l97RoutedBefore proves the router is using port49 just before a local console cell. A proof made within 15 s by the
// cell before it, in the same state, stands for this one too, so the pool of login tokens lasts.
func (x *l96Env) l97RoutedBefore(id, state string) bool {
	if x.routedState == state && time.Since(x.routedAt) < 15*time.Second {
		x.n.fact(fmt.Sprintf("%s: the router was using port49 just before this cell (the proof after the cell before it, %d s ago).", id, int(time.Since(x.routedAt).Seconds())))
		return true
	}
	return x.l97RoutedNow(id, state, "before")
}

func (x *l96Env) l97RoutedAfter(id, state string) bool { return x.l97RoutedNow(id, state, "after") }

func (x *l96Env) l97RoutedNow(id, state, side string) bool {
	if x.proofGate.Blocked(state) {
		x.n.fact(fmt.Sprintf("%s: no proof tried %s this cell: the proof for the state `%s` failed %d times in a row, so the state is given up and its cells are NOT MEASURED.", id, side, state, l97GiveUpAfterMiss))
		x.routedState = ""
		return false
	}
	ok, tries, waited := x.l97Routed(state)
	x.n.fact(fmt.Sprintf("%s: port49 drew a record of a login of a made-up user with a wrong password %s this cell, showing the router was using port49 for the state `%s`: %v (%d tries, waited %d s).", id, side, state, ok, tries, int(waited.Seconds())))
	x.proofGate.Record(state, ok)
	if ok {
		x.routedState, x.routedAt = state, time.Now()
	} else {
		x.routedState = ""
	}
	return ok
}

// ---------------------------------------------------------------------------
// EOS: the back-out of the two console lines, in the file's order
// ---------------------------------------------------------------------------

// l97EOSBackOutBase is break-glass on the console in the three states with the enable password set and EL's lines off:
// the device as it is before the paste, which the back-out must return to (bo0-*).
func (x *l96Env) l97EOSBackOutBase() []l96Obs {
	var cells []l96Obs
	for _, st := range []string{"stopped", "up", "error"} {
		cells = append(cells, x.cellConsole("bo0-"+st, "new", st, breakglassUser, breakglassPassword, "breakglass"))
	}
	return cells
}

// l97EOSBackOutMissing is the cells EL's apply would have led to (the empty answer and the back-out), NOT MEASURED because
// EL could not be put on the device.
func (x *l96Env) l97EOSBackOutMissing(why string) []l96Obs {
	var out []l96Obs
	for _, id := range []string{"k-empty-stopped", "k-empty-up", "k-empty-error"} {
		o := x.newObs(id, "new+EL", strings.TrimPrefix(id, "k-empty-"), "low", "console")
		o.Missing = why
		out = append(out, o)
	}
	for _, s := range l97EOSBackOutSteps {
		for _, st := range []string{"stopped", "up", "error"} {
			o := x.newObs(s.id+"-"+st, "new", st, "breakglass", "console")
			o.Missing = why
			out = append(out, o)
		}
	}
	return out
}

// l97EOSBackOutCells runs the file's back-out from EL complete: `no aaa authentication enable console local`, then
// `no aaa authentication login console local`, with break-glass on the console in the three states after each step. A step
// that cannot be pushed or read back makes its cells and the later ones NOT MEASURED.
func (x *l96Env) l97EOSBackOutCells() []l96Obs {
	var cells []l96Obs
	why := ""
	for i, s := range l97EOSBackOutSteps {
		left, lines := "", "new" // after the last step both lines are gone
		if i < len(l97EOSBackOutSteps)-1 {
			left, lines = "EV", "new+EV" // the login line alone is what is left after the enable line is off
		}
		if why == "" {
			why = x.l97EOSBackOutPush(s.line, left)
		}
		for _, st := range []string{"stopped", "up", "error"} {
			if why != "" {
				o := x.newObs(s.id+"-"+st, lines, st, "breakglass", "console")
				o.Missing = why
				cells = append(cells, o)
				continue
			}
			cells = append(cells, x.cellConsole(s.id+"-"+st, lines, st, breakglassUser, breakglassPassword, "breakglass"))
		}
	}
	return cells
}

// l97EOSBackOutPush pushes one line of the back-out and reads the device back: what is left of EL is exactly `left` ("EV"
// is the login line alone, "" nothing). It sets x.candidate to what is left, so teardown and the caller undo the rest.
func (x *l96Env) l97EOSBackOutPush(line, left string) (missing string) {
	if x.halt != "" {
		return x.halt
	}
	if x.undoBad != "" {
		return x.undoBad
	}
	x.toBase()
	err := x.admin(func(c *cliConn) error {
		from := len(c.transcript())
		pushErr := x.push(c, line)
		x.warnings("back-out: "+line, c.transcript(), from)
		if pushErr != nil {
			if strings.Contains(pushErr.Error(), "was refused") {
				missing = "step_refused"
				_, _ = c.sendExpect("end", 45*time.Second, c.prompt)
				return nil
			}
			return pushErr
		}
		raw, err := x.candidateReadback(c)
		if err != nil {
			return err
		}
		if left == "" {
			if _, none := l96CandidatePresent("EL", raw); !none {
				missing = "step_not_removed"
			}
			return nil
		}
		if _, none := l96CandidatePresent("EC", raw); !none {
			missing = "step_not_removed"
		}
		if all, _ := l96CandidatePresent(left, raw); !all {
			missing = "stage_below_not_whole"
		}
		return nil
	})
	if err != nil {
		x.haltRun("admin_path_lost", err)
		return x.halt
	}
	x.n.fact(fmt.Sprintf("back-out step `%s`: what is left of EL read back as expected: %v (%s)", line, missing == "", orWhy(missing)))
	if missing == "" {
		x.candidate = left
	}
	return missing
}
