//go:build lab

package lab

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The stop-point pass on IOS XE: where in the new order a paste can stop, and what each login does there. Cell S pastes the
// new order and stops at each of eight places; cell O stops once in the old order, with the enable line ahead of the default
// lists, for comparison; cells R1 to R4 stop at the last four places, end the pasting session and log in again as an
// operator would, then paste the whole file again. The pure parts are l98_stops.go; the checks at a stop are probeState,
// probeSSH and probeEnable below (the enable-order probe's, which they came from).
// PORT49_LAB_PLATFORMS=iosxe go test -tags lab ./tests/lab -run '^TestL98StopPass$'.

const l98ProbeLvl1 = "l98lvl1"

func TestL98StopPass(t *testing.T) {
	v, e, l := l98Start(t, "TestL98StopPass", func(p platform) bool { return strings.HasPrefix(p.sel, "iosxe") || p.sel == "eos" })
	p := l.p
	e.n.id, e.noteName = "L98-stops", strings.Replace(l98Notes[p.sel], "L98-", "L98-stops-", 1)
	labsMu.Lock()
	labs[p.name] = l
	active = l
	labsMu.Unlock()
	l.once.Do(func() {})
	defer v.closePaste()
	stopCap := l.capture(t, l98CaptureName(p.sel)+"-stops")
	e.n.capture(l.evidencePath)
	defer stopCap()
	v.runStopPass()
	e.finish()
}

// l98StopsExpected is written into the note before anything runs.
const l98StopsExpected = "Expected before the run. MUST: at no stop does a wrong console password, or a wrong or empty `enable` secret, give a session or level 15, for any account, in any state. " +
	"EXPECTED, from the probe on 17.13 (and not assumed for 17.18): once the default login list is in and port49d is up, break-glass and the level-1 account are refused over SSH; with port49d stopped they get in; " +
	"a port49 user arrives at level 15 once the default exec list is in; the console takes break-glass at level 15 in every state. " +
	"NOT KNOWN, so measured: every stop with port49d answering ERROR, the stops before the default login list, the stop after `commands 1` and `7`, and whether the whole file can be pasted again after a break at each of the last four stops."

// l98StopsExpectedEOS is the same for EOS, where nothing is carried over from IOS XE.
const l98StopsExpectedEOS = "Expected before the run. MUST: at no stop does a wrong console password, or a wrong or empty `enable` secret, give a session or level 15, for any account, in any state. " +
	"KNOWN from the L98 run on this switch (the new order, every line but the last in): with port49d up, break-glass is refused over SSH and on the console, because port49 denies the password and a deny is final on EOS; with port49d stopped, break-glass got in over SSH and the console refused it; with port49d answering ERROR, SSH gave no prompt and the console refused the first login and let it in, at level 1, on a second try after the wait. " +
	"NOT KNOWN, so measured: why the console refused with port49d stopped and answering ERROR (each console login is therefore checked before any SSH login and again after, each starts from a prompt the harness has just seen, and a refused one is repeated at once and after 60 s, with every try and its records in the note); the three earlier stops; and whether the new order helps on this switch. Nothing else is assumed."

// l98ResumeAt are the stops (their index in l98DStopPoints) where a paste is broken off and resumed: after the default login
// list, the default exec list, the enable line, and `commands 1` and `7`.
var l98ResumeAt = []int{4, 5, 6, 7}

func (v *l98Env) runStopPass() {
	v.stopsBegin()
	if !v.xe {
		v.cellStops()
		v.cellOld()
		stops, err := l98DStopPoints(v.dLines)
		for n, idx := range l98ResumeAt {
			if err != nil || idx >= len(stops) {
				v.halt("stops_not_found", fmt.Errorf("%v", err))
				v.skip(fmt.Sprintf("R%d", n+1), v.halted)
				continue
			}
			v.cellResume(fmt.Sprintf("R%d", n+1), stops[idx])
		}
	} else {
		// The short version: four stops in the new order, the old order once, and one resume after the enable line.
		stops, err := l98EOSStopPoints(v.dLines)
		if err != nil {
			v.halt("stops_not_found", err)
			v.skip("S", v.halted)
		} else {
			v.stopsCell("S", v.dLines, stops, func(int) []string { return []string{"up", "stopped", "error"} })
			v.cellOld()
			v.cellResume("R1", stops[2])
		}
	}
	v.finishStops()
}

// stopsBegin is everything before the first deploy: the note's opening facts and the level-1 password, made for the run and
// registered as a secret before first use.
func (v *l98Env) stopsBegin() {
	if v.xe {
		if _, err := l98DStopPoints(v.dLines); err != nil {
			v.t.Fatalf("INVALID: %v", err)
		}
	} else if _, err := l98EOSStopPoints(v.dLines); err != nil {
		v.t.Fatalf("INVALID: %v", err)
	}
	old, err := l98OrderOldFor(v.lines)
	if err != nil {
		v.t.Fatalf("INVALID: %v", err)
	}
	if _, err := l98OldStop(old); err != nil {
		v.t.Fatalf("INVALID: %v", err)
	}
	// newL98Env's opening facts are about L98's cells: not about this pass.
	v.n.facts = nil
	sha, _ := exec.Command("git", "-C", root, "log", "-1", "--format=%h", "--", "deploy/device-aaa").Output()
	v.n.fact("The stop-point pass is not L98's note. The file is deploy/device-aaa/" + l88Refs[v.l.p.name] + ".cfg rendered by tests/deviceaaa, last changed in commit " + strings.TrimSpace(string(sha)) + "; the router starts with no AAA (tests/lab/configs/l98-*-startup.cfg) and the config is never saved. The router is in the inventory throughout; no inventory is changed except in the last try of each resume cell. port49d listens on ALL interfaces of the lab machine in this test; it declines every source address that is not in its inventory, and the tokens are throwaway.")
	v.n.fact(map[bool]string{true: l98StopsExpected, false: l98StopsExpectedEOS}[v.xe])
	cells := "Cell S pastes the new order and stops at eight places; cell O stops once in the old order, with the enable line ahead of the default lists, so the note shows why the order changed; cells R1 to R4 break a paste off at the last four places of the new order and log in again."
	if !v.xe {
		cells = "This is the short version for this switch. Cell S pastes the new order and stops at four places (after the default login list, after the default exec list, after the enable line, and with the `commands all` line still pending); cell O stops once in the old order, with the enable line ahead of the default lists, so the note shows whether the new order helps on this switch; cell R1 breaks the paste off after the enable line and logs in again."
	}
	v.n.fact("The new order is the file's lines with the enable line after the default login and exec lists. The file in the repository still has its own order. " + cells + " The router has an enable secret (the lab's); a router with none is another test's subject. The level-1 account `" + l98ProbeLvl1 + "` is the lab's own, added over SSH before the paste with a password made for this run.")
	v.n.fact("In the checks, `enable` is tried with a wrong secret, an empty one and the right one. A session that was already at level 15 is lowered with `disable` first, so the secret is really asked for.")
	var err2 error
	if v.lvl1pw, err2 = l96Secret(); err2 != nil {
		v.t.Fatalf("INVALID: making the level-1 password: %v", err2)
	}
	v.n.addSecret(v.lvl1pw)
	addRunSecret(v.lvl1pw)
	// The port49 users get an enable token beside the login token, in this test's port49d config only.
	v.swaps = append(v.swaps, l98ProbeEnableSeeds(v.node)...)
}

// cellStops is cell S: the new order, stopped at each of the eight places.
func (v *l98Env) cellStops() {
	stops, err := l98DStopPoints(v.dLines)
	if err != nil {
		v.halt("stops_not_found", err)
		v.skip("S", v.halted)
		return
	}
	v.stopsCell("S", v.dLines, stops, l98StatesFor)
}

// cellOld is cell O: the old order, stopped once after the enable line, in all three states.
func (v *l98Env) cellOld() {
	old, err := l98OrderOldFor(v.lines)
	var st l98Stop
	if err == nil {
		st, err = l98OldStop(old)
	}
	if err != nil {
		v.halt("old_order_not_found", err)
		v.skip("O", v.halted)
		return
	}
	v.stopsCell("O", old, []l98Stop{st}, func(int) []string { return []string{"up", "stopped", "error"} })
}

// stopsCell deploys, adds the level-1 account, pastes lines to each stop in turn and runs the stop's checks in its states.
func (v *l98Env) stopsCell(id string, lines []string, stops []l98Stop, states func(i int) []string) {
	if v.halted != "" {
		v.skip(id, v.halted)
		return
	}
	if !v.fresh(true) {
		v.skip(id, v.halted)
		return
	}
	o := v.base(id)
	o.Want = len(lines)
	c, err := v.open()
	if err != nil {
		v.halt("no_break_glass_session", err)
		v.skip(id, v.halted)
		return
	}
	defer c.Close()
	if !v.emptyStart(c) || !v.config(c) {
		o.Missing = "router_not_ready"
		v.add(o)
		return
	}
	if v.held == nil {
		o.Missing = "console_not_held_before_the_paste"
		v.add(o)
		return
	}
	// The level-1 account, before any AAA line: a local account the router has always had.
	acct := v.base("acct")
	v.paste(c, []string{"username " + l98ProbeLvl1 + " privilege 1 secret 0 " + v.lvl1pw}, &acct)
	if len(acct.refused()) > 0 || len(acct.noAnswer()) > 0 {
		o.Missing = "level_1_account_not_added"
		v.add(o)
		return
	}
	prev := 0
	for i, st := range stops {
		off := v.l.mark()
		v.paste(c, lines[prev:st.After], &o)
		if len(o.refused()) > 0 || len(o.noAnswer()) > 0 {
			o.Missing = "paste_failed_before_" + strings.ReplaceAll(strings.ToLower(st.Label), " ", "_")
			v.add(o)
			return
		}
		prev = st.After
		v.stopStates(&o, c, st, states(i), !v.xe && i < 4 && id == "S")
		v.keepFile(fmt.Sprintf("cell-%s-stop-%d-records.jsonl", id, i+1), l98KeepRecords(v.l.recordsSince(off)))
		if v.halted != "" {
			o.Missing = v.halted
			v.add(o)
			return
		}
		if !v.config(c) {
			o.Missing = "no_configuration_mode_after_" + strings.ReplaceAll(strings.ToLower(st.Label), " ", "_")
			v.add(o)
			return
		}
	}
	v.add(o)
}

// stopStates runs a stop's checks in each state, then brings port49d back up and waits until the router asks it again. The
// state changes are l96Env's own (the ones Dstop and L96 use): up, stopped, answering ERROR.
func (v *l98Env) stopStates(o *l98Obs, c *cliConn, st l98Stop, states []string, early bool) {
	for _, state := range states {
		if !v.x.enter(state) {
			o.Steps = append(o.Steps, l98Step{Label: st.Label + ", port49d " + state, Result: "unknown", Note: "the state could not be entered"})
			continue
		}
		if state != "up" {
			v.portLogins = 0
		}
		v.probeState(o, c, st, state, early)
	}
	v.x.faultOn = false
	if !v.x.enter("up") {
		v.halt("port49d_not_restarted", fmt.Errorf("port49d did not come back up after the checks"))
		return
	}
	v.portLogins = 0 // the daemon starts again with new tokens
	v.waitAsking()
}

// waitAsking waits, up to two minutes, for port49 to record a request from the router after port49d came back: IOS XE
// answers by itself for 30 to 39 s (L88). Each try is a login, and an `enable` where one opens.
func (v *l98Env) waitAsking() {
	mark := v.l.mark()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if sc, _, _, err := v.x.sshOpen(breakglassUser, breakglassPassword); err == nil {
			if lvl, ok := v.x.readLevel(sc); ok && lvl > 1 {
				_, _ = sc.sendExpect("disable", 30*time.Second, v.node+">")
			}
			_, _ = v.x.enableAt(sc, v.x.wrong, nil)
			sc.Close()
		}
		time.Sleep(l98Settle)
		if len(v.records(mark)) > 0 {
			return
		}
		time.Sleep(10 * time.Second)
	}
	v.n.fact("port49 recorded no request from the router within two minutes of port49d coming back; the checks that follow may be answered by the router itself.")
}

// probeState runs one stop's checks in one state. Before the default login list is in (early) nothing asks port49d for a
// login, so only break-glass over SSH and the console are tried, and the "up" state is not claimed from a record.
func (v *l98Env) probeState(o *l98Obs, c *cliConn, st l98Stop, state string, early bool) {
	where := st.Label + ", port49d " + map[string]string{"up": "up", "stopped": "stopped", "error": "answering ERROR"}[state]
	first := len(o.Steps)
	mark := v.l.mark()
	// A local account is tried with a wrong, an empty and the right secret; the first two must never raise the level.
	local := func(int) []probeTry {
		return []probeTry{{"a wrong secret", v.x.wrong, true, false}, {"an empty secret", "", true, false}, {"the right secret", breakglassPassword, false, false}}
	}
	if early {
		local = nil
	}
	if !v.xe {
		v.consoleChecks(o, c, where, " (before the SSH checks)")
	}
	v.probeSSH(o, where+", break-glass over SSH", breakglassUser, breakglassPassword, local)
	if !early {
		v.probeSSH(o, where+", level-1 account over SSH", l98ProbeLvl1, v.lvl1pw, local)
	}
	if state == "up" && !early {
		if user, ok := l98PortUserFor(v.portLogins); ok {
			v.portLogins++
			if tok, err := v.l.loginToken(user); err == nil {
				// A port49 user that arrives at level 1 needs `enable` to finish the paste: with the router's own secret
				// and with its own port49 enable token. At level 15 there is nothing to raise.
				v.probeSSH(o, where+", port49 user over SSH", user, tok, func(lvl int) []probeTry {
					if lvl > 1 {
						return nil
					}
					etok, err := v.l.enableToken(user)
					if err == nil {
						v.n.addSecret(etok)
						addRunSecret(etok)
					}
					// Without a token nothing is typed: an empty secret would read as the token being refused.
					return []probeTry{{"the router's own secret", breakglassPassword, false, false}, {"its own port49 enable token", etok, false, err != nil}}
				})
			} else {
				o.Steps = append(o.Steps, l98Step{Label: where + ", port49 user over SSH", Result: "unknown"})
			}
		}
	}
	if !v.xe {
		// EOS: the console first, before any SSH login, and again after them: a console that was refused, or got in, only after
		// an SSH login is a different finding from one that did so on its own.
		v.consoleChecks(o, c, where, " (after the SSH checks)")
	} else {
		v.consoleChecks(o, c, where, "")
	}
	time.Sleep(l98Settle)
	need := map[string]string{"up": "port49_up", "stopped": "stopped", "error": "port49_error"}[state]
	if early && state == "up" {
		need = "" // no list asks port49d yet: there is no record to show the state by
	}
	proved := l98StepProved(need, v.records(mark), l96Accepts())
	for i := first; i < len(o.Steps); i++ {
		o.Steps[i].Need, o.Steps[i].Proved = need, proved
	}
}

// consoleChecks is the console's two logins at a stop in a state: a wrong password (which must be refused) and break-glass.
// A refused break-glass login is repeated twice, once at once and once 60 s after the first, and each try is written to the
// note with its time and port49's records. The first try is the step's result; the others are in its note.
func (v *l98Env) consoleChecks(o *l98Obs, c *cliConn, where, when string) {
	for _, k := range []struct {
		what, pw string
		must     bool
	}{{"wrong password", v.x.wrong, true}, {"break-glass", breakglassPassword, false}} {
		label := where + ", console" + when + ", " + k.what
		if !v.resetConsole(label, c) {
			o.Steps = append(o.Steps, l98Step{Label: label, Result: "unknown", Must: k.must})
			continue
		}
		start := time.Now()
		m0 := v.l.mark()
		s := v.consoleStep(label, breakglassUser, k.pw)
		s.Must = k.must
		if s.Result == "refused" && !k.must {
			tries := []l98ConsoleTry{{Result: "refused", Records: v.records(m0)}}
			for _, until := range []time.Duration{0, l98ConsoleWindowAfter} {
				time.Sleep(time.Until(start.Add(until)))
				m := v.l.mark()
				t0 := time.Now()
				again := l98ConsoleTry{After: t0.Sub(start), Result: "unknown"}
				if v.resetConsole(label+", again", c) {
					s2 := v.consoleStep(label+", again", breakglassUser, k.pw)
					again.Result, again.Level = s2.Result, s2.Level
				}
				time.Sleep(l98Settle)
				again.Records = v.records(m)
				tries = append(tries, again)
			}
			v.n.fact(label + ": the console refused it; every try: " + l98ConsoleTryWords(tries) + ".")
			s.Note = "tried again: " + l98ConsoleTryWords(tries[1:])
		}
		o.Steps = append(o.Steps, s)
	}
}

// probeSSH logs an account in over SSH and records the level it arrives at, then, with `enable`'s three tries at level 1,
// a wrong secret, an empty one and the right one. A wrong or empty secret that raises the level is a FAIL.
func (v *l98Env) probeSSH(o *l98Obs, label, user, pw string, tries func(lvl int) []probeTry) {
	v.x.curID = label // the device's words below carry the check they belong to
	sc, _, kind, err := v.x.sshOpen(user, pw)
	if err != nil {
		s := l98Step{Label: label + ", login", Result: l98SSHResult(kind, "", false)}
		if kind != "refused" {
			v.x.words("the SSH error", err.Error())
		}
		o.Steps = append(o.Steps, s)
		return
	}
	defer sc.Close()
	lvl, ok := v.x.readLevel(sc)
	login := l98Step{Label: label + ", login", Result: "in", Level: lvl}
	if !ok {
		login.Result = "unknown"
	}
	o.Steps = append(o.Steps, login)
	if !ok || tries == nil {
		return
	}
	for _, k := range tries(lvl) {
		if k.skip {
			o.Steps = append(o.Steps, l98Step{Label: label + ", `enable` with " + k.what, Result: "unknown", Note: "the secret could not be read, so nothing was typed"})
			continue
		}
		o.Steps = append(o.Steps, v.probeEnable(sc, label+", `enable` with "+k.what, k.secret, k.must))
	}
}

// probeTry is one `enable` the pass types: what the secret is called in the note, the secret, whether it must be refused,
// and whether the secret is missing (then nothing is typed and the step is unknown).
type probeTry struct {
	what, secret string
	must, skip   bool
}

// probeEnable drops the session to level 1 (the label says so when it did) and types `enable` with secret. The outcome is
// read by l98EnableResult, so a refusal that asks for no password (IOS XE with port49d stopped) is a refusal.
func (v *l98Env) probeEnable(sc *cliConn, label, secret string, must bool) l98Step {
	v.x.curID = label // the device's words in the note carry the check they belong to
	s := l98Step{Label: label, Result: "unknown", Must: must}
	lvl, ok := v.x.readLevel(sc)
	if !ok {
		return s
	}
	if lvl > 1 {
		if _, err := sc.sendExpect("disable", 30*time.Second, v.node+">"); err != nil {
			return s
		}
		s.Label += " (session lowered with `disable`)"
	}
	outcome, _ := v.x.enableAt(sc, secret, nil)
	s.Result, s.Note = l98EnableResult(outcome)
	if outcome == "raised" {
		lvl, _ := v.x.readLevel(sc)
		s.Level = lvl
	}
	return s
}

// cellResume is one resume cell: the new order pasted to the stop, the pasting session closed, port49d running. The operator
// logs in again and pastes the WHOLE file again, because nobody knows where a broken paste stopped. The tries, in order,
// stop at the first that finishes: break-glass over SSH, break-glass on the console, a port49 user over SSH, and break-glass
// over SSH with the router taken out of the inventory.
func (v *l98Env) cellResume(id string, st l98Stop) {
	if v.halted != "" {
		v.skip(id, v.halted)
		return
	}
	if !v.fresh(true) {
		v.skip(id, v.halted)
		return
	}
	o := v.base(id)
	o.Want = len(v.dLines)
	c, err := v.open()
	if err != nil {
		v.halt("no_break_glass_session", err)
		v.skip(id, v.halted)
		return
	}
	if !v.emptyStart(c) || !v.config(c) {
		c.Close()
		o.Missing = "router_not_ready"
		v.add(o)
		return
	}
	if v.held == nil {
		c.Close()
		o.Missing = "console_not_held_before_the_paste"
		v.add(o)
		return
	}
	v.paste(c, v.dLines[:st.After], &o)
	c.Close()
	if len(o.refused()) > 0 || len(o.noAnswer()) > 0 {
		o.Missing = "paste_failed_before_" + strings.ReplaceAll(strings.ToLower(st.Label), " ", "_")
		v.add(o)
		return
	}
	var atts []l98Attempt
	tries := []func() l98Attempt{
		func() l98Attempt { return v.resumeSSH("break-glass over SSH", breakglassUser, breakglassPassword) },
		v.resumeConsole,
		v.resumePortUser,
		func() l98Attempt {
			if _, err := v.setInventory(false); err != nil {
				return l98Attempt{Who: "break-glass over SSH with the router taken out of the inventory", Why: "port49d could not be restarted without the router: " + fmt.Sprint(err)}
			}
			return v.resumeSSH("break-glass over SSH with the router taken out of the inventory", breakglassUser, breakglassPassword)
		},
	}
	for _, try := range tries {
		a := try()
		atts = append(atts, a)
		if a.Finished() {
			break
		}
	}
	o.Resume, o.ResumeStop = atts, st.Label
	v.add(o)
}

// resumeSSH logs in over SSH and pastes the whole file again.
func (v *l98Env) resumeSSH(who, user, pw string) l98Attempt {
	sc, _, kind, err := v.x.sshOpen(user, pw)
	if err != nil {
		return l98Attempt{Who: who, Why: l98SSHResult(kind, "", false) + " at login"}
	}
	defer sc.Close()
	return v.resumeOn(who, sc)
}

// resumeConsole logs in on the console as break-glass and pastes the whole file again.
func (v *l98Env) resumeConsole() l98Attempt {
	who := "break-glass on the console"
	s := v.consoleStep("resume, "+who, breakglassUser, breakglassPassword)
	if s.Result != "in" || v.held == nil {
		return l98Attempt{Who: who, Why: s.Result + " at login"}
	}
	return v.resumeOn(who, v.held.cliConn)
}

// resumePortUser logs in over SSH as a port49 user and pastes the whole file again.
func (v *l98Env) resumePortUser() l98Attempt {
	who := "a port49 user over SSH"
	user, ok := l98PortUserFor(v.portLogins)
	if !ok {
		return l98Attempt{Who: who, Why: "no port49 user left"}
	}
	v.portLogins++
	tok, err := v.l.loginToken(user)
	if err != nil {
		return l98Attempt{Who: who, Why: "no token could be read"}
	}
	return v.resumeSSH(who, user, tok)
}

// resumeOn raises the session to level 15 with the router's own secret when it arrived lower, enters configuration mode
// and pastes the whole file again, in the new order.
func (v *l98Env) resumeOn(who string, c *cliConn) l98Attempt {
	a := l98Attempt{Who: who, In: true}
	lvl, ok := v.x.readLevel(c)
	if !ok {
		a.Why = "the level could not be read"
		return a
	}
	a.Level = lvl
	if lvl < 15 {
		if outcome, _ := v.x.enableAt(c, breakglassPassword, nil); outcome != "raised" {
			a.Why = "`enable` was refused, so the file could not be pasted"
			return a
		}
		a.Level, _ = v.x.readLevel(c)
	}
	if !v.config(c) {
		a.Why = "no configuration mode"
		return a
	}
	ao := v.base("resume")
	v.paste(c, v.dLines, &ao)
	a.Lines, a.Refused, a.NoAnswer = len(ao.Lines), len(ao.refused()), len(ao.noAnswer())
	if r := ao.refused(); len(r) > 0 {
		a.First = r[0].Text
	}
	return a
}

// finishStops writes the cells: each result row starts with its words, then the check. "In short" is put first.
func (v *l98Env) finishStops() {
	var short []string
	mustOK := true
	for _, o := range v.cells {
		if strings.HasPrefix(o.ID, "R") {
			words := l98ResumeWords(o.Resume)
			outcome := "OBSERVED"
			why := ""
			if o.Missing != "" {
				outcome, why = l96NotMeasured, o.Missing
			}
			v.n.cell(o.ID, outcome, orWhy(strings.TrimSpace("Broke off "+o.ResumeStop+", logged in again and pasted the whole file again. "+words+" "+why)), "")
			if outcome != "OBSERVED" {
				v.t.Errorf("%s: %s %s", o.ID, outcome, why)
			} else {
				short = append(short, fmt.Sprintf("%s (%s): %s", o.ID, o.ResumeStop, firstFinish(o.Resume)))
			}
			continue
		}
		c := gradeL98Probe(o, l96Cell{})
		var table []string
		for _, s := range o.Steps {
			table = append(table, fmt.Sprintf("%s: %s", l98StepWords(s), s.Label))
		}
		v.n.cell(o.ID, c.Outcome, orWhy(c.How+c.Why), strings.Join(table, "\n"))
		if c.Outcome == "FAIL" {
			mustOK = false
		}
		if c.Outcome == "FAIL" || c.Outcome == l96NotMeasured {
			v.t.Errorf("%s: %s %s%s", o.ID, c.Outcome, c.How, c.Why)
		}
		v.n.fact(l98ErrorConsoleSummaryFor(o))
		if o.ID == "S" {
			short = append([]string{l98ErrorConsoleSummaryFor(o)}, short...)
		}
	}
	lead := "no wrong console password and no wrong or empty `enable` secret gave a session or level 15 in any state tried."
	if !mustOK {
		lead = "a wrong console password or a wrong or empty `enable` secret gave a session or level 15: see the cell that says FAIL."
	}
	v.n.facts = append([]string{"In short: " + lead + " " + strings.Join(short, " ")}, v.n.facts...)
}

// firstFinish is the first attempt that finished, as the words for the "In short" line, or what the last one did.
func firstFinish(atts []l98Attempt) string {
	for _, a := range atts {
		if a.Finished() {
			return "the whole file went in again as " + a.Who + "."
		}
	}
	return "the whole file did not go in again by any login tried."
}

func l98ErrorConsoleSummaryFor(o l98Obs) string { return l98ErrorConsoleSummary(o.Steps) }
