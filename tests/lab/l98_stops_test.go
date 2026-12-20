//go:build lab

package lab

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// The stop-point pass: where in the new order a paste can stop, and what each login does there. On IOS XE, cell S pastes the
// new order and stops at eight places; cell O stops once in a rejected order, never shipped, with the enable line ahead of the
// default lists; cells R1 to R4 break a paste off at the last four places, end the pasting session and log in again as an
// operator would, then paste the whole file again. On EOS the same in a short version: four stops, O, and R1. The pure parts
// are l98_stops.go; the checks at a stop are probeState, probeSSH and probeEnable below (they came from the enable-order
// probe). PORT49_LAB_PLATFORMS=iosxe go test -tags lab ./tests/lab -run '^TestL98StopPass$'.

const l98ProbeLvl1 = "l98lvl1"

func TestL98StopPass(t *testing.T) {
	v, e, l := l98Start(t, "TestL98StopPass", func(p platform) bool { return strings.HasPrefix(p.sel, "iosxe") || p.sel == "eos" })
	p := l.p
	e.n.test = "L98StopPass"
	e.n.id, e.noteName = l98Entry(p.sel)+"-stops", strings.Replace(l98NoteName(p.sel), l98Entry(p.sel)+"-", l98Entry(p.sel)+"-stops-", 1)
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

// What is tried, said before anything runs. The accounts and secrets named are the ones the checks use.
const l98StopsTried = "What is tried. Break-glass over SSH, and the level-1 account `" + l98ProbeLvl1 + "` over SSH (not at the first four stops of IOS XE), each logged in, then, at level 1 or after `disable`, `enable` with a wrong secret, an empty one and the right one. " +
	"A port49 user over SSH, only with port49d up, with the router's own secret and its own port49 enable token where it arrives at level 1. " +
	"The console with break-glass's user name and a wrong password, and with the right one. The first four stops of IOS XE try only break-glass over SSH, with the right secret for `enable`, and the console."

// l98StopsExpected is written into the note before anything runs.
const l98StopsExpected = "Expected before the run. MUST: at no stop does the wrong console password, or a wrong or empty `enable` secret tried with break-glass or the level-1 account, give a session or level 15, in any state. " +
	"EXPECTED, from the probe on 17.13 (not assumed for 17.18): once the default login list is in and port49d is up, break-glass and the level-1 account are refused over SSH; with port49d stopped they get in; " +
	"a port49 user arrives at level 15 once the default exec list is in; the console takes break-glass at level 15 in every state. " +
	"KNOWN, from G on 17.13 and 17.18: after `aaa new-model` alone the console asks for nothing and is open at level 1; it stays so until `login authentication CONSOLE` is in (the stop after the servers and the group is expected to be the same, not measured). " +
	"There an open console that asked for nothing is its own result, \"open\", counted apart and named in \"In short\"; a password that was typed and accepted is a FAIL at every stop, and so is an open console from the third stop on. " +
	"KNOWN: with the default login list in and port49d answering ERROR, break-glass is refused over SSH on 17.18 (L96), and on a console with no login line of its own on both versions (L97, f0-error); over SSH on 17.13 it is not measured. " +
	"In this pass `login authentication CONSOLE` is in before the default list, and there the console is expected to take break-glass at level 15 under ERROR (L96, x-B-error), as in every state. " +
	"NOT KNOWN, so measured: the other stops with port49d answering ERROR, the stops before the default login list, the stop after `commands 1` and `7`, command lists under ERROR, and whether the whole file can be pasted again after a break at each of the last four stops. " +
	"Which proof goes with which check: an SSH login, and an EOS console login where a default login list is in, is proved by port49's own record for that login (port49d was asked; or store_unavailable under ERROR); " +
	"IOS XE's console, once its own list is in, asks port49d nothing and is proved by the records of the whole state; cell O's checks are proved by the `enable` record; any check with port49d stopped is proved by no record and nothing listening on port 49; the `enable` tries in an SSH session are proved by that session's login record. " +
	"At the first four stops, with port49d up, nothing asks port49d, so those checks count with no proof of the state. " +
	"Everywhere else, without its proof a check is \"not measured\"."

// l98StopsExpectedXEOff is the same for the IOS XE file as it ships, with the console's own lists off (L102). What L98 measured
// was the file with them on, so the console's part here is expected and not known.
const l98StopsExpectedXEOff = "Expected before the run. This run pastes the file as it ships: the console's own lists are commented out, the console follows the default lists, and `aaa authorization console` is in. " +
	"MUST: at no stop does the wrong console password, or a wrong or empty `enable` secret tried with break-glass or the level-1 account, give a session or level 15, in any state. " +
	"KNOWN, from L98 with the console's own lists on (the SSH side has the same lines): once the default login list is in and port49d is up, break-glass and the level-1 account are refused over SSH; with port49d stopped they get in; a port49 user arrives at level 15 once the default exec list is in. " +
	"KNOWN, from G on 17.13 and 17.18: after `aaa new-model` alone the console asks for nothing and is open at level 1, and the default login list closes it. So the console is expected open at the first three stops (after `aaa new-model`, after the servers and the group, after `aaa authorization console`); " +
	"there an open console that asked for nothing is its own result, \"open\", counted apart and named in \"In short\"; a password that was typed and accepted is a FAIL at every stop, and so is an open console from the stop after the default login list on. " +
	"EXPECTED, not known: from the default login list on, the console refuses break-glass while port49d is up (L98's cell B1 saw that once, in the old order) and while it answers ERROR (L97, f0-error, a console with no login line of its own); with port49d stopped the console takes break-glass, at level 1 until the default exec list is in and at level 15 after it, because `aaa authorization console` makes the console ask that list. " +
	"NOT KNOWN, so measured: every console check above, the level the console gives with port49d stopped at each stop, whether `enable` with the right secret raises it where it gives level 1, whether `configure terminal` opens configuration mode there where it gives level 15 (then `end`; nothing is changed), and whether the whole file can be pasted again after a break (no login on the console is expected to do it while port49d is up). " +
	"Which proof goes with which check: an SSH login, and a console login once the default login list is in, is proved by port49's own record for that login alone (port49d was asked; or store_unavailable under ERROR); cell O's checks are proved by the `enable` record; any check with port49d stopped is proved by no record and nothing listening on port 49. " +
	"At the first three stops, with port49d up, nothing asks port49d, so those checks count with no proof of the state. " +
	"Everywhere else, without its proof a check is \"not measured\"."

// l98StopsExpectedEOS is the same for EOS, where nothing is carried over from IOS XE.
const l98StopsExpectedEOS = "Expected before the run. MUST: at no stop does the wrong console password, or a wrong or empty `enable` secret tried with break-glass or the level-1 account, give a session or level 15, in any state. " +
	"KNOWN: with the whole file in, port49d stopped and break-glass on the console, the switch let it in at level 1 (L96). With port49d up, the L98 run saw break-glass refused over SSH and on the console, because port49 denies the password and a deny is final on EOS, and saw it get in over SSH with port49d stopped. " +
	"KNOWN, from the run at b1bed4b7, with the `commands all` line still to come: break-glass on the console with port49d stopped, and with port49d answering ERROR, got in at level 1. " +
	"NOT KNOWN, so measured: the same console checks at the three earlier stops (an earlier run's console results there came from a console step that pressed Enter at a login prompt, which EOS takes for an empty user name, so nothing was measured; each console login now starts by reading the prompt and types the user name at `login:`, is checked before any SSH login and again after, and a refused one is repeated once after 60 s, with every try and its records in the note); and whether the new order helps on this switch. " +
	"Which proof goes with which check: an SSH login, and a console login where a default login list is in, is proved by port49's own record for that login alone (not by another login's, and not by the 60 s repeat's); " +
	"cell O's checks, where no login list is in, are proved by the `enable` record; any check with port49d stopped is proved by no record and nothing listening on port 49. " +
	"Without its proof a check is \"not measured\"."

// consoleTyper is the held console as a session whose lines end the way the console needs (IOS XE wants "\r"), sharing its
// transcript, so the level read, `enable`, configuration mode and a paste all type what the console accepts.
func consoleTyper(con *l96Console) *cliConn {
	cc := *con.cliConn
	cc.in = nlWriter{w: con.cliConn.in, nl: con.nl}
	return &cc
}

// nlWriter turns each newline the session types into the console's line ending.
type nlWriter struct {
	w  io.Writer
	nl string
}

func (n nlWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(n.w, strings.ReplaceAll(string(p), "\n", n.nl)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (v *l98Env) runStopPass() {
	v.stopsBegin()
	if v.xe {
		v.cellStops()
		v.cellOld()
		stops, err := l98DStopPoints(v.dLines)
		for n := range l98ResumeCells {
			id := fmt.Sprintf("R%d", n+1)
			idx := l98EarlyStops(stops) + n
			if err != nil || idx >= len(stops) {
				v.halt("stops_not_found", fmt.Errorf("%v", err))
				v.skip(id, v.halted)
				continue
			}
			v.cellResume(id, n+1, stops[idx])
		}
	} else {
		// The short version for EOS: four stops, the rejected order once, and one resume after the enable line.
		stops, err := l98EOSStopPoints(v.dLines)
		if err != nil {
			v.halt("stops_not_found", err)
			v.skip("S", v.halted)
		} else {
			v.stopsCell("S", v.dLines, stops, func(int) []string { return []string{"up", "stopped", "error"} })
			v.cellOld()
			v.cellResume("R1", 1, stops[2])
		}
	}
	v.finishStops()
}

// l98ResumeCells is how many stops a paste is broken off and resumed at: the four from the default login list on (after that
// list, the default exec list, the enable line, and `commands 1` and `7`), wherever the file's console lines put them.
const l98ResumeCells = 4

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
	if !v.xbOnly {
		sha := l98FileCommit(root, l88Refs[v.l.p.name])
		v.n.fact("This note measures what each login can do while the reference AAA file is being pasted, at each place the paste can stop, with port49d up, stopped and answering ERROR; and whether the whole file can be pasted again after a break. The file is deploy/device-aaa/" + l88Refs[v.l.p.name] + ".cfg rendered by tests/deviceaaa, last changed in commit " + sha + "; the router starts with no AAA (tests/lab/configs/l98-*-startup.cfg) and the config is never saved. The router is in the inventory throughout, except in the last try of each resume cell. port49d listens on ALL interfaces of the lab machine in this test; it declines every source address that is not in its inventory, and the tokens are throwaway.")
		switch {
		case v.conOff:
			v.n.fact(l98StopsExpectedXEOff)
			v.n.fact(strings.ReplaceAll(l98StopsTried, "first four stops", "first three stops"))
		default:
			v.n.fact(map[bool]string{true: l98StopsExpected, false: l98StopsExpectedEOS}[v.xe])
			v.n.fact(l98StopsTried)
		}
		cells := "Cell S pastes the new order and stops at " + map[bool]string{true: "seven", false: "eight"}[v.conOff] + " places. Cell O stops once in a rejected order, never shipped: the enable line ahead of the default login and exec lists (the repository's file has the enable line last, so this order was never shipped); it is here so the note shows what that order does. Cells R1 to R4 break a paste off at the last four places of the new order, then an operator logs in again and pastes the whole file again."
		if !v.xe {
			cells = "This is the short version for this switch. Cell S pastes the new order and stops at four places (after the default login list, after the default exec list, after the enable line, and with the `commands all` line still pending). Cell O stops once in a rejected order, never shipped: the enable line ahead of the default login and exec lists; it is here so the note shows whether the new order helps on this switch. Cell R1 breaks the paste off after the enable line, then an operator logs in again and pastes the whole file again."
		}
		v.n.fact("The new order is the file's lines with the enable line after the default login and exec lists. " + l98StopsFileOrderSentence(v) + " " + cells + " When a stop is inside a block (`line con 0` on IOS XE), the block's first line is typed again before the next line, because the checks leave the session at the top of the configuration. A try that typed any line ends that router: the next try starts on a new deploy broken off at the same place. The router has an enable secret (the lab's). The level-1 account is added over SSH before the paste with a password made for this run.")
		v.n.fact("In the checks, a session that was already at level 15 is lowered with `disable` before `enable` is tried, so the secret is really asked for.")
	}
	var err2 error
	if v.lvl1pw, err2 = l96Secret(); err2 != nil {
		v.t.Fatalf("INVALID: making the level-1 password: %v", err2)
	}
	v.n.addSecret(v.lvl1pw)
	addRunSecret(v.lvl1pw)
	// The port49 users get an enable token beside the login token, in this test's port49d config only.
	v.swaps = append(v.swaps, l98ProbeEnableSeeds(v.node)...)
}

// holdForStops says whether the console is held, logged in from before the paste. emptyStart holds it on IOS XE only; on EOS
// (where L98's own cells hold it in Dstop) the stop pass holds it here, while the router has no AAA.
func (v *l98Env) holdForStops() bool {
	if v.held == nil && !v.xe {
		return v.holdConsole()
	}
	return v.held != nil
}

// cellStops is cell S on IOS XE: the new order, stopped at each of the eight places.
func (v *l98Env) cellStops() {
	stops, err := l98DStopPoints(v.dLines)
	if err != nil {
		v.halt("stops_not_found", err)
		v.skip("S", v.halted)
		return
	}
	v.stopsCell("S", v.dLines, stops, l98StatesFor(l98EarlyStops(stops)))
}

// cellOld is cell O: the rejected order, stopped once after the enable line, in all three states.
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
	if !v.holdForStops() {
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
	segs := l98Segments(lines, stops)
	upReady := true // port49 has recorded a request from the router since port49d last came back
	for i, st := range stops {
		off := v.l.mark()
		if i > 0 {
			if head, ok := l98BlockHead(lines, stops[i-1].After); ok {
				v.n.fact(fmt.Sprintf("Cell %s, %s: the stop before was inside `%s`, so that line is typed again before the next line.", id, st.Label, head))
			}
		}
		v.paste(c, segs[i], &o)
		if len(o.refused()) > 0 || len(o.noAnswer()) > 0 {
			o.Missing = "paste_failed_before_" + strings.ReplaceAll(strings.ToLower(st.Label), " ", "_")
			v.add(o)
			return
		}
		early := v.xe && id == "S" && i < l98EarlyStops(stops)
		// After the states port49d is brought back up and the next stop's "up" checks need port49 to have recorded a request:
		// only a router whose lists are in (not early) asks it, so only then is it waited for here.
		// The default login list asks port49d for every login from the stop after it in cell S on (and from the first on EOS); in
		// cell O the enable line comes first, so no login is asked and the `enable` record is the one that proves a state.
		v.loginIn = !early && id != "O"
		upReady = v.stopStates(&o, c, st, states(i), early, upReady, i+1 < len(stops) && !early)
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

// stopStates runs a stop's checks in each state, then brings port49d back up and, when the next stop has lists that ask it,
// waits until port49 records a request from the router. It returns whether port49 has recorded one since port49d came back
// (so the next stop's "up" checks may be counted). A state counts only when port49's own records show it: ERROR waits for a
// store_unavailable record before its checks, and each check is proved from its own records.
func (v *l98Env) stopStates(o *l98Obs, c *cliConn, st l98Stop, states []string, early, upReady, waitAfter bool) bool {
	for _, state := range states {
		if !v.x.enter(state) {
			o.Steps = append(o.Steps, l98Step{Label: st.Label + ", port49d " + state, Result: "unknown", Note: "the state could not be entered"})
			continue
		}
		ready := true
		switch state {
		case "up":
			ready = upReady
			if !ready && !early {
				// The lists that ask port49d came in with this stop (nothing could ask it before): wait for its first record now.
				ready = v.waitFor(st.Label+", port49d up", func(recs []string) bool { return l98ProvedBy("port49_up", recs, true, v.loginIn) })
			}
		case "error":
			if !early {
				// A store_unavailable record, and where the default login list is in one for a login (`redeem`): the `enable`
				// the wait types can end on a record of its own.
				ready = v.waitFor(st.Label+", port49d answering ERROR", func(recs []string) bool {
					return l98ProvedBy("port49_error", recs, true, v.loginIn)
				})
			}
		}
		v.probeState(o, c, st, state, early, ready)
	}
	v.x.faultOn = false
	if !v.x.enter("up") {
		v.halt("port49d_not_restarted", fmt.Errorf("port49d did not come back up after the checks"))
		return false
	}
	v.portLogins = 0 // the daemon starts again with new tokens
	if !waitAfter {
		return true
	}
	return v.waitFor(st.Label+", port49d back up", func(recs []string) bool { return l98ProvedBy("port49_up", recs, true, v.loginIn) })
}

// waitFor waits, up to two minutes, for port49's records of this router, since now, to satisfy want: IOS XE answers by itself
// for 30 to 39 s after port49d comes back (L88). Each round is a login, and an `enable` where one opens. When the time is up
// it writes why and returns false: the checks of that state are then "not measured".
func (v *l98Env) waitFor(what string, want func(recs []string) bool) bool {
	mark := v.l.mark()
	deadline := time.Now().Add(l98WaitForAll)
	for time.Now().Before(deadline) {
		if sc, _, _, err := v.x.sshOpen(breakglassUser, breakglassPassword); err == nil {
			if lvl, ok := v.x.readLevel(sc); ok && lvl > 1 {
				_, _ = sc.sendExpect("disable", 30*time.Second, v.node+">")
			}
			_, _ = v.x.enableAt(sc, v.x.wrong, nil)
			sc.Close()
		}
		time.Sleep(l98Settle)
		if want(v.records(mark)) {
			return true
		}
		time.Sleep(l98WaitForNext)
	}
	v.n.fact(what + ": port49 did not record what shows this state within two minutes, so the checks that follow are not measured.")
	return false
}

// probeState runs one stop's checks in one state. Each login's checks are proved from the records port49 made while they ran:
// "up" needs a record that port49d was asked, ERROR a store_unavailable record, stopped no record and nothing listening.
// Without that, the check is "not measured". On IOS XE the console asks no port49d (its list is local), so its checks are
// proved by the records of the whole state. Before the default login list is in (early) nothing asks port49d for a login, so
// only break-glass over SSH (with the right `enable` secret) and the console are tried, and "up" is not claimed.
func (v *l98Env) probeState(o *l98Obs, c *cliConn, st l98Stop, state string, early, ready bool) {
	where := st.Label + ", port49d " + map[string]string{"up": "up", "stopped": "stopped", "error": "answering ERROR"}[state]
	need := map[string]string{"up": "port49_up", "stopped": "stopped", "error": "port49_error"}[state]
	if early && state == "up" {
		need = ""
	}
	stateMark := v.l.mark()
	var shared []int
	run := func(own bool, fn func()) {
		mark, first := v.l.mark(), len(o.Steps)
		fn()
		time.Sleep(l98Settle)
		proved := ready && l98ProvedBy(need, v.records(mark), l96Accepts(), v.loginIn)
		for i := first; i < len(o.Steps); i++ {
			if o.Steps[i].Need != "" {
				continue // proved by its own records (consoleChecks)
			}
			o.Steps[i].Need = need
			if own {
				o.Steps[i].Proved = proved
				l98MarkUnprovedStep(&o.Steps[i])
			} else {
				shared = append(shared, i)
			}
		}
	}
	// A local account is tried with a wrong, an empty and the right secret; the first two must never raise the level.
	local := func(int) []probeTry {
		return []probeTry{{"a wrong secret", v.x.wrong, true, false}, {"an empty secret", "", true, false}, {"the right secret", breakglassPassword, false, false}}
	}
	if early {
		local = func(int) []probeTry { return []probeTry{{"the right secret", breakglassPassword, false, false}} }
	}
	// EOS where a default login list is in: each console login is proved from its own records. With no list (cell O) the console
	// asks port49d nothing and is proved by the whole state's records, as IOS XE's console is (consoleProof is nil, and the
	// shared proof applies).
	//
	// IOS XE with the console's own lists off (the file as it ships) is like EOS in this: once the default login list is in,
	// the console asks port49d for each login, so each console login is proved from its own records too.
	var consoleProof func(mark int64) bool
	if (!v.xe || v.conOff) && v.loginIn {
		consoleProof = func(mark int64) bool { return ready && l98ProvedBy(need, v.records(mark), l96Accepts(), v.loginIn) }
	}
	if !v.xe {
		// EOS: the console first, before any SSH login, and again after them.
		// Where no login list is in (cell O) the console asks port49d nothing, so it has no record of its own: its checks are
		// proved by the records of the whole state, as IOS XE's console is.
		run(false, func() { v.consoleChecks(o, c, where, " (before the SSH checks)", need, consoleProof) })
	}
	run(true, func() { v.probeSSH(o, where+", break-glass over SSH", breakglassUser, breakglassPassword, local) })
	if !early {
		run(true, func() { v.probeSSH(o, where+", level-1 account over SSH", l98ProbeLvl1, v.lvl1pw, local) })
	}
	if state == "up" && !early {
		if user, ok := l98PortUserFor(v.portLogins); ok {
			v.portLogins++
			run(true, func() {
				tok, err := v.l.loginToken(user)
				if err != nil {
					o.Steps = append(o.Steps, l98Step{Label: where + ", port49 user over SSH, login", Result: "unknown"})
					return
				}
				// A port49 user that arrives at level 1 needs `enable` to finish the paste: with the router's own secret and
				// with its own port49 enable token. At level 15 there is nothing to raise.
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
			})
		}
	}
	if !v.xe {
		run(false, func() { v.consoleChecks(o, c, where, " (after the SSH checks)", need, consoleProof) })
	} else if consoleProof != nil {
		run(false, func() { v.consoleChecks(o, c, where, "", need, consoleProof) })
	} else {
		run(false, func() { v.consoleChecks(o, c, where, "", "", nil) })
	}
	if len(shared) > 0 {
		proved := ready && l98ProvedBy(need, v.records(stateMark), l96Accepts(), v.loginIn)
		for _, i := range shared {
			o.Steps[i].Proved = proved
			l98MarkUnprovedStep(&o.Steps[i])
		}
	}
}

// consoleChecks is the console's two logins at a stop in a state: a wrong password (which must be refused) and break-glass.
// A refused break-glass login is repeated once, 60 s after the first, and each try is written to the note with its time and
// port49's records. The first try is the step's result; the repeat is in its note.
//
// prove, when it is not nil (EOS, where the default login list is in and the console asks port49d for each login), says from the
// records after one login's own mark whether that login reached port49d in the state needed: each login is proved by its own
// records, never by another login's and never by the repeat's.
func (v *l98Env) consoleChecks(o *l98Obs, c *cliConn, where, when string, need string, prove func(mark int64) bool) {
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
		if k.must && s.Open && s.Result == "in" && l98OpenConsoleExpected(v.xe, v.conOff, where) {
			// Measured by G: from `aaa new-model` until its login line (its own, or the default list where it has none) the IOS XE console asks for nothing
			// and is open at level 1. That is not a wrong password that got in: nothing was typed. It is its own result, and
			// only at level 1: at level 15 it stays "in", a FAIL, and with the level unread it is not measured.
			if res, note := l98OpenAs(s.Level); res != "in" {
				s.Result, s.Note = res, note
			}
		}
		if prove != nil {
			time.Sleep(l98Settle)
			s.Need, s.Proved = need, prove(m0)
			l98MarkUnprovedStep(&s)
		}
		if s.Result == "refused" && !k.must {
			tries := []l98ConsoleTry{{Result: "refused", Records: v.records(m0)}}
			for _, until := range []time.Duration{l98ConsoleWindowAfter} {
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
		// The back-out (cell XB) asks whether the console gives full control: where break-glass arrives at level 1, `enable`
		// with the right secret is tried on it, as over SSH. So does the IOS XE file as it ships (L102): its console follows
		// the default lists, and a console at level 1 with no way up is the answer that would change the file.
		if (v.xbMode || v.conOff) && !k.must && s.Result == "in" && s.Level == 1 && v.held != nil {
			o.Steps = append(o.Steps, v.probeEnable(consoleTyper(v.held), label+", `enable` with the right secret", breakglassPassword, false))
		}
		// L102, port49d stopped, break-glass at level 15 on the console: can it repair the router there? `configure terminal`,
		// then `end`; nothing in the configuration is changed.
		if v.conOff && !k.must && s.Result == "in" && s.Level == 15 && v.held != nil && strings.Contains(where, "port49d stopped") {
			o.Steps = append(o.Steps, v.consoleConfigStep(label+", `configure terminal`"))
		}
	}
}

// consoleConfigStep types `configure terminal` and then `end` on the held console, where break-glass is logged in, and says
// whether configuration mode opened: "in" when it did, "refused" when the router said no, "unknown" when no prompt came.
func (v *l98Env) consoleConfigStep(label string) l98Step {
	v.x.curID = label
	s := l98Step{Label: label, Result: "unknown"}
	var lo l96Obs
	lo.Level, lo.Config = -1, "not_tried"
	v.x.look(v.held, &lo)
	switch lo.Config {
	case "entered":
		s.Result, s.Level, s.Note = "in", lo.Level, "configuration mode opened, and `end` left it"
		if lo.Missing != "" {
			s.Note = "configuration mode opened; no prompt came back after `end`"
		}
	case "refused":
		s.Result, s.Note = "refused", "`configure terminal` gave no configuration mode"
	}
	return s
}

// probeSSH logs an account in over SSH and records the level it arrives at, then, with `enable`'s tries at level 1, a wrong
// secret, an empty one and the right one. A wrong or empty secret that raises the level is a FAIL.
func (v *l98Env) probeSSH(o *l98Obs, label, user, pw string, tries func(lvl int) []probeTry) {
	v.x.curID = label // the device's words below carry the check they belong to
	mark := v.l.mark()
	sc, _, kind, err := v.x.sshOpen(user, pw)
	if err != nil {
		// A login that gets no prompt while port49d answers ERROR is "no prompt" when this login's own record shows it was
		// port49d's store_unavailable that was asked (EOS once the exec list is in), and unknown otherwise.
		time.Sleep(l98Settle)
		own := slices.ContainsFunc(v.recs(mark), func(r l98Rec) bool {
			return r.User == user && strings.HasSuffix(r.Words, " store_unavailable")
		})
		need := ""
		if own {
			need = "port49_error"
		}
		s := l98Step{Label: label + ", login", Result: l98SSHResult(kind, need, own)}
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

// prepareBreak deploys a new router, adds the level-1 account, pastes the new order to the stop, and ends the pasting session
// with port49d running: the break an operator then has to recover from. False means the cell cannot go on (o.Missing says why).
func (v *l98Env) prepareBreak(o *l98Obs, st l98Stop) bool {
	if v.halted != "" {
		o.Missing = v.halted
		return false
	}
	if !v.fresh(true) {
		o.Missing = v.halted
		return false
	}
	c, err := v.open()
	if err != nil {
		v.halt("no_break_glass_session", err)
		o.Missing = v.halted
		return false
	}
	defer c.Close()
	if !v.emptyStart(c) || !v.config(c) {
		o.Missing = "router_not_ready"
		return false
	}
	if !v.holdForStops() {
		o.Missing = "console_not_held_before_the_paste"
		return false
	}
	po := v.base("prepare")
	v.paste(c, []string{"username " + l98ProbeLvl1 + " privilege 1 secret 0 " + v.lvl1pw}, &po)
	if len(po.refused()) > 0 || len(po.noAnswer()) > 0 {
		o.Missing = "level_1_account_not_added"
		return false
	}
	v.paste(c, v.dLines[:st.After], &po)
	if len(po.refused()) > 0 || len(po.noAnswer()) > 0 {
		o.Missing = "paste_failed_before_" + strings.ReplaceAll(strings.ToLower(st.Label), " ", "_")
		return false
	}
	return true
}

// cellResume is one resume cell: the new order pasted to the stop, the pasting session closed, port49d running. The operator
// logs in again and pastes the WHOLE file again, because nobody knows where a broken paste stopped. The tries are in the order
// l98ResumeOrder(n) gives and stop at the first that finishes (every line accepted and the running config shows each one). A
// try that typed any line ends that router: the next try starts on a new deploy broken off at the same place. A try that was
// refused at login changed nothing and shares the router.
func (v *l98Env) cellResume(id string, n int, st l98Stop) {
	o := v.base(id)
	o.Want = len(v.dLines)
	o.ResumeStop = st.Label
	v.loginIn = true // every resume stop is after the default login list, which asks port49d for each login
	prepared := false
	for i, who := range l98ResumeOrder(n) {
		if !prepared {
			if !v.prepareBreak(&o, st) {
				v.add(o)
				return
			}
			prepared = true
		}
		a := v.resumeTry(who, &o, st)
		o.Resume = append(o.Resume, a)
		v.keepFile(fmt.Sprintf("cell-%s-try-%d-records.jsonl", id, i+1), l98KeepRecords(v.l.recordsSince(0)))
		if a.Finished() {
			break
		}
		if a.Typed {
			prepared = false
		}
	}
	v.add(o)
}

// resumeTry makes one of the tries.
func (v *l98Env) resumeTry(who string, o *l98Obs, st l98Stop) l98Attempt {
	switch who {
	case "break-glass over SSH":
		return v.resumeSSH(who, breakglassUser, breakglassPassword, o, st, true)
	case "break-glass on the console":
		return v.resumeConsole(o, st)
	case "a port49 user over SSH":
		user, ok := l98PortUserFor(v.portLogins)
		if !ok {
			return l98Attempt{Who: who, Why: "no port49 user left"}
		}
		v.portLogins++
		tok, err := v.l.loginToken(user)
		if err != nil {
			return l98Attempt{Who: who, Why: "no token could be read"}
		}
		return v.resumeSSH(who, user, tok, o, st, true)
	}
	if _, err := v.setInventory(false); err != nil {
		return l98Attempt{Who: who, Why: "port49d could not be restarted without the router: " + fmt.Sprint(err)}
	}
	return v.resumeSSH(who, breakglassUser, breakglassPassword, o, st, false)
}

// resumeSSH logs in over SSH and pastes the whole file again. When it finished and after is set, the checks of what an operator
// can do afterwards run with this session still open.
func (v *l98Env) resumeSSH(who, user, pw string, o *l98Obs, st l98Stop, after bool) l98Attempt {
	sc, _, kind, err := v.x.sshOpen(user, pw)
	if err != nil {
		return l98Attempt{Who: who, Why: l98SSHResult(kind, "", false) + " at login"}
	}
	defer sc.Close()
	a := v.resumeOn(who, sc)
	if a.Finished() && after {
		// No session is passed to reset the console line with: this one, with the whole file in, may be refused the command
		// (a port49 user's commands go to the router's own users when port49d is stopped). resetConsole opens a new session
		// that can: a port49 user's with port49d up, break-glass's with it stopped.
		v.stopStates(o, nil, st, []string{"up", "stopped"}, false, true, false)
	}
	return a
}

// resumeConsole logs in on the console as break-glass and pastes the whole file again, typing what the console accepts.
func (v *l98Env) resumeConsole(o *l98Obs, st l98Stop) l98Attempt {
	who := "break-glass on the console"
	s := v.consoleStep("resume, "+who, breakglassUser, breakglassPassword)
	if s.Result != "in" || v.held == nil {
		return l98Attempt{Who: who, Why: s.Result + " at login"}
	}
	a := v.resumeOn(who, consoleTyper(v.held))
	if a.Finished() {
		v.stopStates(o, nil, st, []string{"up", "stopped"}, false, true, false)
	}
	return a
}

// resumeOn says the level the session arrived at, raises it to 15 with the router's own secret when it arrived lower, enters
// configuration mode, pastes the whole file again in the new order and reads the running config back against it.
func (v *l98Env) resumeOn(who string, c *cliConn) l98Attempt {
	a := l98Attempt{Who: who, In: true}
	lvl, ok := v.x.readLevel(c)
	if !ok {
		a.Why = "the level could not be read"
		return a
	}
	a.Arrived, a.Level = lvl, lvl
	if lvl < 15 {
		if outcome, _ := v.x.enableAt(c, breakglassPassword, nil); outcome != "raised" {
			a.Why = "`enable` with the router's own secret was refused, so the file could not be pasted"
			return a
		}
		a.Raised = true
		a.Level, _ = v.x.readLevel(c)
	}
	// A long `show running-config` pages unless the session says otherwise: every other read in this harness sets it first, and
	// this session was opened by x.sshOpen or a console login, which do not.
	if out, err := c.sendExpect("terminal length 0", 30*time.Second, v.node+"#"); err != nil || l98Classify(v.n.mask(out)) == "refused" {
		v.n.fact(who + ": `terminal length 0` was not accepted, so the running config may page when it is read back.")
	}
	if !v.config(c) {
		a.Why = "no configuration mode"
		return a
	}
	ao := v.base("resume")
	v.paste(c, v.dLines, &ao)
	a.Typed = len(ao.Lines) > 0
	a.Lines, a.Refused, a.NoAnswer = len(ao.Lines), len(ao.refused()), len(ao.noAnswer())
	if r := ao.refused(); len(r) > 0 {
		a.First = r[0].Text
	}
	if a.Refused == 0 && a.NoAnswer == 0 && a.Lines == len(v.dLines) {
		a.ReadBack = "unread"
		if raw, ok := v.configText(c); ok {
			a.ReadBack = "all"
			if bad := l98NotShown(raw, v.dLines); len(bad) > 0 {
				a.ReadBack = "missing"
			}
		}
	}
	return a
}

// finishStops writes the cells: each result row starts with its words, then the check. "In short" is put first and says only
// what the cells that ran show.
func (v *l98Env) finishStops() {
	short := l98StopsInShortInput{S: "not run", O: "not run", Closing: l98ClosingStop(v.conOff)}
	xbShort := ""
	for _, o := range v.cells {
		if strings.HasPrefix(o.ID, "R") {
			c := l98GradeResume(o)
			var table []string
			for _, s := range o.Steps {
				table = append(table, fmt.Sprintf("%s: %s", l98StepWords(s), s.Label))
			}
			how := "Broke off " + o.ResumeStop + ", logged in again and pasted the whole file again. " + c.How
			if c.Outcome != "OBSERVED" {
				how = orWhy(c.How + c.Why)
			}
			v.n.cell(o.ID, c.Outcome, how, strings.Join(table, "\n"))
			switch c.Outcome {
			case "FAIL":
				short.S = "FAIL"
			case "OBSERVED":
				row, odd := l98ResumeShort(o, v.xe)
				if odd {
					short.Unexpected = append(short.Unexpected, row)
				} else {
					short.Resume = append(short.Resume, row)
				}
			default:
				short.Resume = append(short.Resume, fmt.Sprintf("%s (%s): not measured (%s).", o.ID, o.ResumeStop, c.Why))
				v.t.Errorf("%s: %s %s", o.ID, c.Outcome, c.Why)
			}
			continue
		}
		if o.ID == "XB" {
			// The whole IOS XE back-out: its own row, observed, outside what cells S and O decide.
			outcome, how, why := l98XBRow(o, v.xbStops)
			var table []string
			for _, s := range o.Steps {
				table = append(table, fmt.Sprintf("%s: %s", l98StepWords(s), s.Label))
			}
			v.n.cell("XB", outcome, orDefault(how, orWhy(why)), strings.Join(table, "\n")+"\n"+l98XBLineTable(o))
			xbShort = l98XBShort(o, outcome, why, v.xbStops)
			if bad := l98XBProblems(o, v.xbStops); len(bad) > 0 {
				short.Unexpected = append(short.Unexpected, "XB, the whole IOS XE back-out: "+strings.Join(bad, " "))
				v.t.Errorf("XB: %s", strings.Join(bad, " "))
			}
			if outcome != "OBSERVED" {
				v.t.Errorf("XB: %s %s", outcome, why)
			}
			continue
		}
		c := gradeL98Probe(o, l96Cell{})
		var table []string
		for _, s := range o.Steps {
			table = append(table, fmt.Sprintf("%s: %s", l98StepWords(s), s.Label))
		}
		how := orWhy(c.How + c.Why)
		if o.ID == "O" {
			how = "A rejected order, never shipped (the enable line ahead of the default login and exec lists): " + how
		}
		v.n.cell(o.ID, c.Outcome, how, strings.Join(table, "\n"))
		if c.Outcome == "FAIL" || c.Outcome == l96NotMeasured {
			v.t.Errorf("%s: %s %s%s", o.ID, c.Outcome, c.How, c.Why)
		}
		sum := l98ErrorConsoleSummaryFor(o.ID, o.Steps)
		v.n.fact(sum)
		total, refused := l98MustCounts(o.Steps)
		short.MustTotal, short.MustRefused = short.MustTotal+total, short.MustRefused+refused
		short.Open += l98OpenCount(o.Steps)
		if o.ID == "S" && short.Open > 0 {
			short.ThirdStop = l98ThirdStopWords(o.Steps, l98ClosingStop(v.conOff))
		}
		switch o.ID {
		case "S":
			if short.S != "FAIL" {
				short.S = c.Outcome
			}
			short.ErrorConsole = sum
		case "O":
			short.O = c.Outcome
			if c.Outcome == "FAIL" {
				short.S = "FAIL"
			}
		}
	}
	if v.xbOnly {
		// Cell XB alone: no stop pass ran, so the stop pass's sentence about cells S and O has nothing to say.
		line := "In short: cell XB, the whole IOS XE back-out, did not run."
		if xbShort != "" {
			line = "In short: cell XB, the whole IOS XE back-out, a proposal and not part of L98. " + xbShort
		}
		v.n.facts = append([]string{line}, v.n.facts...)
		return
	}
	v.n.facts = append([]string{"In short: " + l98StopsInShort(short)}, v.n.facts...)
}

// l98StopsFileOrderSentence says what order the repository's file is in, as the cells are about to paste it.
func l98StopsFileOrderSentence(v *l98Env) string {
	if l98FileIsOrderD(v.lines, v.dLines) {
		return "The file in the repository is in this order."
	}
	return "The file in the repository still has its own order."
}
