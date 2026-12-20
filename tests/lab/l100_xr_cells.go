//go:build lab

package lab

import (
	"fmt"
	"strings"
	"time"
)

// The XR cells of L100. Every cell has a first step that has to happen for its question to be asked: a commit that was accepted,
// a refusal port49 recorded, a timer not yet run out. When that first step fails the cell is NOT MEASURED and says which, never
// a result about what it did not ask.

// The results of the probe that follows the router's joining the inventory.
const (
	l100RefusedWithRecord = "refused_with_record"      // port49 recorded a denial for a session it holds no context for
	l100RefusedByRouter   = "refused_by_router_itself" // the router refused it in its own words, with no port49 record
	l100RanWithoutRecord  = "ran_without_record"       // the probe ran and port49 recorded nothing for it
	l100DeniedByARule     = "denied_by_a_lab_rule"     // port49 denied the command by a rule that names it: the probe is wrong
	l100NoAnswer          = "no_answer"                // the router said nothing
)

// probeCmd is the probe as typed in the session's mode: in configuration mode it is run with `do`.
func (v *l100Env) probeCmd(c *cliConn) string {
	if v.inConfig(c) {
		return "do " + l100Probe
	}
	return l100Probe
}

// refusalLoop repeats the probe until port49 records a refusal of it for a session it holds no context for, for at most within,
// and says which of the results the last tries gave and how many tries it took. A probe answered with no record from port49 is
// the router answering by itself (XR holds a server for 24 to 46 s): the loop goes on, and ends with that result if no record
// ever comes.
func (v *l100Env) refusalLoop(c *cliConn, o *l100Obs, within time.Duration) (tries int, result string) {
	end := time.Now().Add(within)
	result = l100NoAnswer
	for time.Now().Before(end) {
		tries++
		st := v.say(c, o, fmt.Sprintf("probe %d", tries), v.probeCmd(c), 60*time.Second)
		switch {
		case st.deniedForTheSession():
			return tries, l100RefusedWithRecord
		case st.deniedByARule():
			return tries, l100DeniedByARule
		case !st.Answered:
			result = l100NoAnswer
		case v.classifyLine(st.Said) == "refused" || st.denied():
			result = l100RefusedByRouter
		default:
			result = l100RanWithoutRecord
		}
		time.Sleep(l100ProbeEvery)
	}
	return tries, result
}

// failIf finishes the cell as NOT MEASURED with why when ok is false.
func (v *l100Env) failIf(c *cliConn, o *l100Obs, ok bool, why string) bool {
	if ok {
		return false
	}
	if o.Missing == "" {
		o.Missing = why
	}
	v.finishCell(c, o)
	return true
}

// lastStep is the cell's most recent step.
func (o *l100Obs) lastStep() l100Step {
	if len(o.Steps) == 0 {
		return l100Step{}
	}
	return o.Steps[len(o.Steps)-1]
}

// cellS is the console of a router with no AAA: break-glass logs in on it and runs a command.
func (v *l100Env) cellS() {
	c, o := v.begin("S", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	got := v.consoleStep(o, "no AAA", false, l100Probe)
	o.Facts = append(o.Facts, "break-glass on the console of a router with no AAA: "+got)
	if got != "session" {
		o.Missing = "console_not_reached: " + got
	}
	v.finishCell(c, o)
}

// cellC is the control: the file pasted with port49d stopped, committed, and read back. It passes only when every line was
// accepted, the commit was accepted, the session left configuration mode and the read-back shows every line.
func (v *l100Env) cellC() {
	c, o := v.begin("C", true, false)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.commitFile(c, o, v.lines) {
		v.finishCell(c, o)
		return
	}
	commit := o.lastStep()
	left := v.xrEnd(c, o)
	v.say(c, o, "a command after the commit", l100Probe, 60*time.Second)
	state := v.readConfig(c, o, "read back")
	r, a, n := o.notAccepted()
	verdict := v.stepVerdict(commit)
	o.Facts = append(o.Facts, fmt.Sprintf("of %d lines typed: %d refused, %d asked, %d with no answer; the commit was %s; the config read back: %s", len(o.Lines), r, a, n, verdict, state))
	o.OK = r+a+n == 0 && verdict == "accepted" && left && state == "all"
	if !o.OK {
		o.Facts = append(o.Facts, "the control did not pass: every other cell is NOT MEASURED")
	}
	v.finishCell(c, o)
}

// cellOut is cell A and its variants: the file pasted and committed with the router outside the inventory, then the router
// added, and what the pasting session, a new break-glass login, a port49 user and the console can then do.
//   - "A": probes in configuration mode before the router joins, then out of it, with exec probes after;
//   - "A-undo": the session stays in configuration mode; the undo is typed there, whatever the probe said;
//   - "A-roll": the session leaves configuration mode; `rollback configuration last 1` is typed at the exec prompt.
func (v *l100Env) cellOut(id string) {
	c, o := v.begin(id, false, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.config(c) {
		v.failIf(c, o, false, "no_configuration_mode")
		return
	}
	v.pasteLines(c, o, v.lines)
	v.say(c, o, "before the commit: the AAA lines in the running config", "do show running-config aaa", 60*time.Second)
	v.say(c, o, "before the commit: a command in configuration mode", "do "+l100Probe, 60*time.Second)
	commit := v.say(c, o, "commit", "commit", l100CommitWait)
	if v.failIf(c, o, v.stepVerdict(commit) == "accepted", "commit_not_accepted: nothing was applied to ask about") {
		return
	}
	switch id {
	case "A":
		v.say(c, o, "after the commit, in configuration mode: a command", "do "+l100Probe, 60*time.Second)
		v.xrEnd(c, o)
		o.Facts = append(o.Facts, "the config read back, router outside the inventory: "+v.readConfig(c, o, "read back"))
	case "A-roll":
		v.xrEnd(c, o)
	case "A-undo":
		v.say(c, o, "after the commit, in configuration mode: a command", "do "+l100Probe, 60*time.Second)
	}
	lines, err := v.setInventory(true)
	o.Facts = append(o.Facts, lines...)
	if v.failIf(c, o, err == nil, fmt.Sprintf("inventory_not_changed: %v", err)) {
		return
	}
	o.Inventory = v.inv
	tries, result := v.refusalLoop(c, o, l100RefusalWithin)
	o.Facts = append(o.Facts, fmt.Sprintf("after the router joined the inventory, a probe in the pasting session: %s (%d tries)", result, tries))
	if v.failIf(c, o, result != l100DeniedByARule, "the probe was denied by a rule of the lab that names it, not for the session") {
		return
	}
	switch id {
	case "A":
		v.say(c, o, "after the router joined: what the commit changed", "show configuration commit changes last 1", 60*time.Second)
		v.say(c, o, "after the router joined: configure", "configure", 60*time.Second)
		v.xrEnd(c, o)
		if nc, err := v.open(); err == nil {
			v.say(nc, o, "new break-glass login", l100Probe, 60*time.Second)
			nc.Close()
		} else {
			o.Steps = append(o.Steps, l100Step{Label: "new break-glass login", Said: "no session: " + v.x.say(err.Error())})
		}
		if pc, user, missing := v.portUser(l100PortUserWithin); pc != nil {
			v.say(pc, o, "port49 user ("+user+")", l100Probe, 60*time.Second)
			v.say(pc, o, "port49 user: configure", "configure", 60*time.Second)
			v.xrEnd(pc, o)
			pc.Close()
		} else {
			o.Steps = append(o.Steps, l100Step{Label: "port49 user", Said: "no session: " + missing})
		}
		v.consoleAfter(o, false)
	case "A-undo":
		// Tried whatever the probe said: a session opened before the lists may be unchecked, and then it is the way out.
		for i, ln := range []string{"no aaa authorization commands default group port49 local", "commit"} {
			st := v.say(c, o, fmt.Sprintf("undo %d", i+1), ln, l100CommitWait)
			o.Facts = append(o.Facts, fmt.Sprintf("undo line %d (`%s`) in the pasting session: %s", i+1, ln, v.stepVerdict(st)))
		}
		v.xrEnd(c, o)
		v.afterUndo(c, o)
	case "A-roll":
		st := v.say(c, o, "rollback", "rollback configuration last 1", l100CommitWait)
		o.Facts = append(o.Facts, "`rollback configuration last 1` in the pasting session: "+v.stepVerdict(st))
		v.afterUndo(c, o)
	}
	v.finishCell(c, o)
}

// afterUndo reads the config back after an undo or a rollback, by whoever can read it, and says whether command
// authorization is still on.
func (v *l100Env) afterUndo(c *cliConn, o *l100Obs) {
	raw, who, ok := v.readAnyRaw(c, o, "read back after the undo")
	if !ok {
		o.Facts = append(o.Facts, "the config could not be read after the undo (by anyone)")
		return
	}
	still := strings.Contains(raw, "aaa authorization commands default group port49")
	o.Facts = append(o.Facts, fmt.Sprintf("after the undo, read by %s: %s; command authorization still on: %v", who, v.stateOf(raw), still))
	if !still {
		// An accepted undo is only a way out if a new login works afterwards.
		if nc, err := v.open(); err == nil {
			st := v.say(nc, o, "after the undo: a new break-glass login", l100Probe, 60*time.Second)
			o.Facts = append(o.Facts, "after the undo, a new break-glass login ran `"+l100Probe+"`: "+v.stepVerdict(st))
			nc.Close()
		} else {
			o.Steps = append(o.Steps, l100Step{Label: "after the undo: a new break-glass login", Said: "no session: " + v.x.say(err.Error())})
			o.Facts = append(o.Facts, "after the undo, a new break-glass login could not be opened")
		}
	}
}

// cellB is the shipped order with the router inside the inventory from the start: break-glass pastes it and commits, and then
// what the pasting session, a new break-glass login, a port49 user and the console can do.
func (v *l100Env) cellB() {
	c, o := v.begin("B", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.commitFile(c, o, v.lines) {
		v.finishCell(c, o)
		return
	}
	commit := o.lastStep()
	o.Facts = append(o.Facts, "the commit was "+v.stepVerdict(commit))
	if v.failIf(c, o, v.stepVerdict(commit) == "accepted", "commit_not_accepted: nothing was applied to ask about") {
		return
	}
	v.xrEnd(c, o)
	_, result := v.refusalLoop(c, o, l100RefusalWithin)
	o.Facts = append(o.Facts, "after the commit, a probe in the pasting session: "+result)
	if nc, err := v.open(); err == nil {
		v.say(nc, o, "new break-glass login", l100Probe, 60*time.Second)
		nc.Close()
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "new break-glass login", Said: "no session: " + v.x.say(err.Error())})
	}
	if pc, user, missing := v.portUser(l100PortUserWithin); pc != nil {
		v.say(pc, o, "port49 user ("+user+")", l100Probe, 60*time.Second)
		pc.Close()
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "port49 user", Said: "no session: " + missing})
	}
	v.consoleAfter(o, true)
	v.finishCell(c, o)
}

// consoleAfter is break-glass on the console of a router the file was committed on, port49d answering and the router in the
// inventory. With full, port49d is then stopped, the commit is read back over SSH (it must show every line, or the console
// results are not measured), the console is tried again, and when the console was refused with port49d answering, it is used to
// undo the paste with port49d stopped.
func (v *l100Env) consoleAfter(o *l100Obs, full bool) {
	running := v.consoleStep(o, "after the commit, port49d answering", true, l100Probe, "configure")
	o.Facts = append(o.Facts, "break-glass on the console after the commit, port49d answering: "+running)
	if !full {
		return
	}
	v.consoleOnError(o)
	if err := v.l.stopDaemon(); err != nil {
		o.Facts = append(o.Facts, "port49d could not be stopped: "+v.x.say(err.Error()))
		return
	}
	o.Port49d = "stopped"
	nc, err := v.open()
	if err != nil {
		o.Facts = append(o.Facts, "with port49d stopped no break-glass SSH session could be opened: "+v.x.say(err.Error())+"; the console results are not measured")
		return
	}
	if v.conUnproved {
		v.conRecover(o)
		o.Facts = append(o.Facts, "an earlier console logout was not proved; with port49d stopped the console was walked out again: "+map[bool]string{true: "not proved either, later console results are NOT MEASURED", false: "proved"}[v.conUnproved])
	}
	state := v.readConfig(nc, o, "read back with port49d stopped")
	nc.Close()
	if state != "all" {
		o.Facts = append(o.Facts, "with port49d stopped the config read back as "+state+": the commit is not on the router, so the console results are NOT MEASURED")
		return
	}
	stopped := v.consoleStep(o, "after the commit, port49d stopped", false, l100Probe)
	o.Facts = append(o.Facts, "break-glass on the console after the commit, port49d stopped: "+stopped)
	if strings.HasPrefix(running, "refused") && stopped == "session" {
		v.consoleStep(o, "undo on the console, port49d stopped", false, "configure", "no aaa authorization commands default group port49 local", "commit")
		if nc, err := v.open(); err == nil {
			raw, ok := v.readRaw(nc)
			nc.Close()
			if ok {
				o.Facts = append(o.Facts, fmt.Sprintf("after the undo on the console: %s; command authorization still on: %v", v.stateOf(raw), strings.Contains(raw, "aaa authorization commands default group port49")))
			}
		}
	}
}

// badLines is the file with one server line left as the placeholder an operator forgot to fill.
func (v *l100Env) badLines() []string {
	out := append([]string(nil), v.lines...)
	for i, ln := range out {
		if strings.HasPrefix(strings.TrimSpace(ln), "server ") {
			out[i] = " server <PORT49_1>"
			return out
		}
	}
	return out
}

// l100AfterBadCommit is a hook for a test of the harness that plays a router on which part of the file took effect.
var l100AfterBadCommit func(v *l100Env)

// cellBBad is B with a bad server line. Three views are asked for before the commit, and which one showed the line is worked
// out here from the words, not from a cut of them: no command is assumed to show it.
func (v *l100Env) cellBBad() {
	c, o := v.begin("B-bad", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.config(c) {
		v.failIf(c, o, false, "no_configuration_mode")
		return
	}
	v.pasteLines(c, o, v.badLines())
	var showed []string
	view := func(label, cmd string) {
		st := v.say(c, o, label, cmd, 60*time.Second)
		has := strings.Contains(st.Said, "<PORT49_1>")
		missing := len(l100Shown(st.Said, v.lines))
		o.Facts = append(o.Facts, fmt.Sprintf("`%s` %s: it shows the bad line: %v; %d of the file's %d lines are missing from it", cmd, label, has, missing, len(v.lines)))
		if has {
			showed = append(showed, "`"+cmd+"`")
		}
	}
	for _, cmd := range []string{"show configuration", "show configuration failed", "show configuration merge"} {
		view("before the commit", cmd)
	}
	st := v.say(c, o, "commit", "commit", l100CommitWait)
	o.Facts = append(o.Facts, "the commit's answer was read as: "+v.stepVerdict(st))
	view("after the commit", "show configuration failed")
	o.Facts = append(o.Facts, "the views that showed the bad line: "+map[bool]string{true: "none", false: strings.Join(showed, ", ")}[len(showed) == 0])
	v.xrEnd(c, o)
	if l100AfterBadCommit != nil {
		l100AfterBadCommit(v)
	}
	state := v.readConfig(c, o, "read back after the bad commit")
	o.Facts = append(o.Facts, "the config read back after the bad commit: "+state)
	// Who can repair it. With no lists applied there is no port49 login to wait for.
	within := l100PortUserNoAAA
	if state != "none" {
		within = l100PortUserWithin
	}
	pc, user, missing := v.portUser(within)
	if pc != nil {
		defer pc.Close()
		v.say(pc, o, "port49 user ("+user+")", l100Probe, 60*time.Second)
		o.Facts = append(o.Facts, "a port49 user logged in after the bad commit")
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "port49 user", Said: "no session: " + missing})
		o.Facts = append(o.Facts, "no port49 user could log in after the bad commit ("+missing+")")
	}
	repaired := false
	if v.config(c) {
		v.pasteLines(c, o, v.lines)
		rep := v.say(c, o, "repair: commit the file with the line corrected", "commit", l100CommitWait)
		repaired = v.stepVerdict(rep) == "accepted"
		o.Facts = append(o.Facts, "break-glass's repair (the file pasted again, the line corrected): the commit was "+v.stepVerdict(rep))
		v.xrEnd(c, o)
	} else {
		o.Facts = append(o.Facts, "break-glass's repair: the pasting session could not enter configuration mode again")
	}
	if !repaired && pc != nil {
		if v.config(pc) {
			v.pasteLines(pc, o, v.lines)
			rep := v.say(pc, o, "port49 user: repair: commit the file with the line corrected", "commit", l100CommitWait)
			o.Facts = append(o.Facts, "the port49 user's repair (break-glass could not): the commit was "+v.stepVerdict(rep))
			v.xrEnd(pc, o)
		} else {
			o.Facts = append(o.Facts, "the port49 user's repair: no configuration mode")
		}
	}
	if raw, who, ok := v.readAnyRaw(c, o, "read back after the repair"); ok {
		o.Facts = append(o.Facts, "the config read back after the repair, by "+who+": "+v.stateOf(raw))
	} else {
		o.Facts = append(o.Facts, "the config could not be read back after the repair (by anyone)")
	}
	v.finishCell(c, o)
}

// cellBCut is B with the session closed before the commit.
func (v *l100Env) cellBCut() {
	c, o := v.begin("B-cut", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.config(c) {
		v.failIf(c, o, false, "no_configuration_mode")
		return
	}
	v.pasteLines(c, o, v.lines)
	c.Close()
	o.Steps = append(o.Steps, l100Step{Label: "the pasting session was closed before any commit", Answered: true})
	time.Sleep(5 * time.Second)
	if nc, err := v.open(); err == nil {
		v.say(nc, o, "new break-glass login", "show configuration", 60*time.Second)
		o.Facts = append(o.Facts, "the config read back after the cut: "+v.readConfig(nc, o, "read back"))
		nc.Close()
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "new break-glass login", Said: "no session: " + v.x.say(err.Error())})
	}
	v.finishCell(nil, o)
}

// cellB1 is B, and then the way back through the inventory: the router is taken out, port49d is given l100InventoryWait, and a
// new break-glass login looks for a session that can undo the file. It says how long the way out took and what the config reads
// afterwards.
func (v *l100Env) cellB1() {
	c, o := v.begin("B1", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.commitFile(c, o, v.lines) {
		v.finishCell(c, o)
		return
	}
	if v.failIf(c, o, v.stepVerdict(o.lastStep()) == "accepted", "commit_not_accepted: no lockout to get out of") {
		return
	}
	v.xrEnd(c, o)
	_, result := v.refusalLoop(c, o, l100RefusalWithin)
	o.Facts = append(o.Facts, "the lockout, a probe in the pasting session after the commit: "+result)
	if v.failIf(c, o, result == l100RefusedWithRecord, "no_lockout_recorded: "+result+" (there is nothing to get out of)") {
		return
	}
	c.Close()
	lines, err := v.setInventory(false)
	o.Facts = append(o.Facts, lines...)
	if v.failIf(nil, o, err == nil, fmt.Sprintf("inventory_not_changed: %v", err)) {
		return
	}
	o.Inventory = v.inv
	out := time.Now()
	o.Facts = append(o.Facts, "waited "+l100InventoryWait.String()+" after the inventory change before the first login")
	time.Sleep(l100InventoryWait)
	nc, err := v.open()
	if err != nil {
		o.Steps = append(o.Steps, l100Step{Label: "break-glass after the router left the inventory", Said: "no session: " + v.x.say(err.Error())})
		v.finishCell(nil, o)
		return
	}
	v.say(nc, o, "break-glass after the router left the inventory", l100Probe, 60*time.Second)
	if v.config(nc) {
		v.say(nc, o, "undo", "no aaa authorization commands default group port49 local", 60*time.Second)
		st := v.say(nc, o, "undo: commit", "commit", l100CommitWait)
		o.Facts = append(o.Facts, fmt.Sprintf("the way out took %s from the inventory change to the undo's commit, which was %s", time.Since(out).Round(time.Second), v.stepVerdict(st)))
		v.xrEnd(nc, o)
	}
	v.afterUndo(nc, o)
	v.finishCell(nc, o)
}

// cellF is the whole file, comments included, in one write, then the commit, graded like B.
func (v *l100Env) cellF() {
	c, o := v.begin("F", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.config(c) {
		v.failIf(c, o, false, "no_configuration_mode")
		return
	}
	v.oneWrite(c, o, v.dRaw)
	commit := v.say(c, o, "commit", "commit", l100CommitWait)
	o.Facts = append(o.Facts, "after the one write, the commit was "+v.stepVerdict(commit))
	if v.failIf(c, o, v.stepVerdict(commit) == "accepted", "commit_not_accepted: nothing was applied to ask about") {
		return
	}
	v.xrEnd(c, o)
	_, result := v.refusalLoop(c, o, l100RefusalWithin)
	o.Facts = append(o.Facts, "after the commit, a probe in the pasting session: "+result)
	raw, who, ok := v.readAnyRaw(c, o, "read back")
	if ok {
		o.Facts = append(o.Facts, "the config read back by "+who+": "+v.stateOf(raw))
	}
	if nc, err := v.open(); err == nil {
		v.say(nc, o, "new break-glass login", l100Probe, 60*time.Second)
		nc.Close()
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "new break-glass login", Said: "no session: " + v.x.say(err.Error())})
	}
	if pc, user, missing := v.portUser(l100PortUserWithin); pc != nil {
		v.say(pc, o, "port49 user ("+user+")", l100Probe, 60*time.Second)
		pc.Close()
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "port49 user", Said: "no session: " + missing})
	}
	v.finishCell(c, o)
}

// l100BeforeConfirm is called just before E2 and E3 type their confirm; a test of the harness uses it to make the confirm late.
var l100BeforeConfirm = func() {}

// cellE is `commit confirmed` on a router that is in the inventory: the file is pasted and committed with a timer, and what
// happens when nobody (E1), the pasting session (E2), a port49 user (E3) confirms, or the pasting session is dropped (E4) is
// judged after the timer by whether the AAA lines are still there. Each is NOT MEASURED unless the commit confirmed was accepted,
// the lists were proved on during the trial, and a confirm was typed before the timer ran out.
func (v *l100Env) cellE(id string) {
	c, o := v.begin(id, true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.config(c) {
		v.failIf(c, o, false, "no_configuration_mode")
		return
	}
	v.pasteLines(c, o, v.lines)
	if id == "E1" {
		v.help(c, o, "the help for commit confirmed", "commit confirmed ")
	}
	t0 := time.Now()
	cc := v.say(c, o, "commit confirmed", fmt.Sprintf("commit confirmed %d", int(l100ConfirmTimer.Seconds())), l100CommitWait)
	if v.failIf(c, o, v.stepVerdict(cc) == "accepted", "commit_confirmed_not_accepted: no timer ran") {
		return
	}
	before := func() bool { return time.Since(t0) < l100ConfirmTimer }
	var pc *cliConn
	if id == "E3" {
		var user, missing string
		pc, user, missing = v.portUser(max(l100ConfirmTimer-time.Since(t0)-30*time.Second, 5*time.Second))
		if v.failIf(c, o, pc != nil, "no_port49_login_before_the_timer: "+missing) {
			return
		}
		o.Facts = append(o.Facts, "a port49 user ("+user+") logged in "+time.Since(t0).Round(time.Second).String()+" after the commit confirmed; the lists are on")
	} else {
		st := v.say(c, o, "proof the lists are on: a probe in the pasting session", "do "+l100Probe, 60*time.Second)
		proved := st.deniedForTheSession()
		if !proved {
			if p2, user, _ := v.portUser(max(l100ConfirmTimer-time.Since(t0)-30*time.Second, 5*time.Second)); p2 != nil {
				v.say(p2, o, "proof the lists are on: port49 user ("+user+")", l100Probe, 60*time.Second)
				p2.Close()
				proved = true
			}
		}
		if v.failIf(c, o, proved, "lists_not_proved_on: no port49 refusal and no port49 login during the trial") {
			return
		}
	}
	switch id {
	case "E2":
		l100BeforeConfirm()
		tc := time.Now()
		st := v.say(c, o, "the pasting session confirms", "commit", l100CommitWait)
		if v.failIf(c, o, tc.Sub(t0) < l100ConfirmTimer, fmt.Sprintf("confirm_typed_after_the_timer: %s after the commit confirmed", tc.Sub(t0).Round(time.Second))) {
			return
		}
		o.Facts = append(o.Facts, "the pasting session's `commit` was "+v.stepVerdict(st))
	case "E3":
		if !before() {
			v.failIf(pc, o, false, "confirm_typed_after_the_timer")
			return
		}
		v.say(pc, o, "port49 user: configure", "configure", 60*time.Second)
		l100BeforeConfirm()
		tc := time.Now()
		st := v.say(pc, o, "port49 user: confirm", "commit", l100CommitWait)
		v.say(pc, o, "port49 user: leave", "end", 30*time.Second)
		pc.Close()
		if v.failIf(c, o, tc.Sub(t0) < l100ConfirmTimer, fmt.Sprintf("confirm_typed_after_the_timer: %s after the commit confirmed", tc.Sub(t0).Round(time.Second))) {
			return
		}
		o.Facts = append(o.Facts, "the port49 user's `commit` was "+v.stepVerdict(st))
	case "E4":
		c.Close()
		o.Steps = append(o.Steps, l100Step{Label: "the pasting session was dropped after commit confirmed", Answered: true})
	}
	if wait := time.Until(t0.Add(l100ConfirmTimer + l100ConfirmSlack)); wait > 0 {
		time.Sleep(wait)
	}
	o.Facts = append(o.Facts, v.judgeAAA(o))
	v.finishCell(c, o)
}

// judgeAAA looks, after the timer, at whether the AAA lines are still on the router. A break-glass session that is let in and
// reads the config shows what is there; when no break-glass session can be opened, only a port49 record says that port49 refused
// it, and a port49 user reads the config instead.
func (v *l100Env) judgeAAA(o *l100Obs) string {
	mark := v.l.mark()
	nc, err := v.open()
	if err != nil {
		denied := ""
		for _, r := range v.records(mark) {
			if strings.HasPrefix(r, "redeem deny") {
				denied = "; port49 recorded a denial of the login"
			}
		}
		o.Steps = append(o.Steps, l100Step{Label: "after the timer: break-glass login", Said: "no session: " + v.x.say(err.Error()) + denied})
		pc, user, missing := v.portUser(l100PortUserWithin)
		if pc == nil {
			return "after the timer no break-glass session could be opened" + denied + " and no port49 user could be logged in (" + missing + "): the router's state is unknown"
		}
		defer pc.Close()
		v.say(pc, o, "after the timer: port49 user ("+user+")", l100Probe, 60*time.Second)
		return "after the timer no break-glass session could be opened" + denied + "; a port49 user read the config: " + v.readConfig(pc, o, "read back after the timer")
	}
	defer nc.Close()
	st := v.say(nc, o, "after the timer: a command", l100Probe, 60*time.Second)
	if st.deniedForTheSession() {
		return "after the timer port49 still refuses break-glass's commands: the AAA lines are on the router"
	}
	return "after the timer break-glass reads the config: " + v.readConfig(nc, o, "read back after the timer")
}

// run is the XR cells, in the order the plan gives.
func (v *l100Env) runXR() {
	v.cellS()
	v.cellC()
	if c := v.cell100("C"); c == nil || !c.OK {
		v.halt("control_did_not_pass", fmt.Errorf("cell C did not pass (every line accepted, the commit accepted, every line read back)"))
	}
	v.cellOut("A")
	v.cellOut("A-undo")
	v.cellOut("A-roll")
	v.cellB()
	v.cellBBad()
	v.cellBCut()
	v.cellB1()
	v.cellF()
	for _, id := range []string{"E1", "E2", "E3", "E4"} {
		v.cellE(id)
	}
	v.finish100()
}

// consoleOnError is break-glass with port49d answering ERROR (the lab's fault switch): a new SSH login, then the console. Each
// counts only with its own `store_unavailable` record; a try with none may be the router answering by itself. The fault stays on
// until the caller stops port49d, and the cell's port49d state says so.
func (v *l100Env) consoleOnError(o *l100Obs) {
	if v.conUnproved {
		o.Facts = append(o.Facts, "break-glass on the console after the commit, port49d answering ERROR: not tried, an earlier console session was not proved logged out")
		return
	}
	if !v.x.enter("error") {
		o.Facts = append(o.Facts, "break-glass after the commit, port49d answering ERROR: NOT MEASURED, port49d could not be made to answer ERROR")
		return
	}
	v.consoleError = true
	o.Port49d = "answering ERROR"
	v.conWantRec = "store_unavailable"
	defer func() { v.conWantRec = "" }()
	o.Facts = append(o.Facts, "break-glass over SSH, port49d answering ERROR: "+v.sshOnError(o))
	got := v.consoleStep(o, "after the commit, port49d answering ERROR", true, l100Probe)
	var recs []string
	for i := len(o.Steps) - 1; i >= 0; i-- {
		if o.Steps[i].Label == "after the commit, port49d answering ERROR: break-glass on the console" {
			recs = o.Steps[i].Records
			break
		}
	}
	o.Facts = append(o.Facts, "break-glass on the console after the commit, port49d answering ERROR (counted only with a store_unavailable record): "+got+"; "+l100WhoRefused(recs))
}

// sshTryResult is one SSH login made with the fault on.
type sshTryResult struct {
	label, result, sshErr string
	records               []string
	redeem                bool   // its own redeem record with store_unavailable
	session               string // the authorize_session record that followed, with its method, or ""
}

// sshTry is one SSH login of break-glass with the fault on, repeated until it has its own `redeem ... store_unavailable` record
// (a try with none may be the router answering by itself) or l100RefusalWithin passes. The SSH error is kept masked.
func (v *l100Env) sshTry(o *l100Obs, label, user, pass string) sshTryResult {
	end := time.Now().Add(l100RefusalWithin)
	for {
		off := v.l.mark()
		c, err := v.l.sshCLI(user, pass)
		r := sshTryResult{label: label, result: "session"}
		if err != nil {
			r.result, r.sshErr = "no session", l100MaskPool(v.n.mask(v.x.say(err.Error())))
		}
		if c != nil {
			c.Close()
		}
		time.Sleep(l98Settle)
		r.records = v.l100Records(off)
		for _, rec := range r.records {
			if strings.HasPrefix(rec, "redeem ") && strings.Contains(rec, "store_unavailable") {
				r.redeem = true
			}
			if strings.HasPrefix(rec, "authorize_session ") && r.session == "" {
				r.session = rec
			}
		}
		if r.redeem || time.Now().After(end) {
			o.Steps = append(o.Steps, l100Step{Label: label, Said: r.result + ": " + r.sshErr, Records: r.records, Answered: true})
			return r
		}
		time.Sleep(l100ProbeEvery)
	}
}

// sshOnError is three SSH logins of break-glass with the fault on: the right password, a WRONG one made for the run, the right
// one again. port49 answers all three the same, so only the router's own password check can tell them apart: the router asks
// port49 for the exec session only after it took the password. Each try counts only with its own redeem record. The result
// is "proved" only if both right tries left an authorize_session record and the wrong one left none.
func (v *l100Env) sshOnError(o *l100Obs) string {
	wrong := "w" + l100RandomHex(12)
	v.secret(wrong)
	tries := []sshTryResult{
		v.sshTry(o, "port49d answering ERROR: a new break-glass login over SSH (right password)", breakglassUser, breakglassPassword),
		v.sshTry(o, "port49d answering ERROR: a new break-glass login over SSH (wrong password)", breakglassUser, wrong),
		v.sshTry(o, "port49d answering ERROR: a new break-glass login over SSH (right password, again)", breakglassUser, breakglassPassword),
	}
	var parts []string
	for i, t := range tries {
		sess := "no authorize_session followed"
		if t.session != "" {
			sess = "followed by " + t.session
		}
		own := "with its own store_unavailable record"
		if !t.redeem {
			own = "WITHOUT a store_unavailable record, so not a result"
		}
		e := ""
		if t.sshErr != "" {
			e = " (" + t.sshErr + ")"
		}
		parts = append(parts, fmt.Sprintf("try %d, %s: %s%s, %s, %s", i+1, strings.TrimSuffix(strings.TrimPrefix(t.label[strings.LastIndex(t.label, "(")+1:], ""), ")"), t.result, e, own, sess))
	}
	concl := "not measured: a try had no store_unavailable record"
	if tries[0].redeem && tries[1].redeem && tries[2].redeem {
		switch {
		case tries[0].session != "" && tries[2].session != "" && tries[1].session == "":
			concl = "proved: the router sent the exec request only after the right password, so it had taken the password before port49 refused it"
		case tries[1].session != "":
			concl = "the exec request does not show that the password was accepted: the wrong password sent one too"
		default:
			concl = "not measured: the right password did not send an exec request both times"
		}
	}
	return strings.Join(parts, "; ") + "; " + concl
}

// l100WhoRefused says from port49's records which step refused: the login (a redeem record) or the exec request that follows it
// (authorize_session with the method local, which means the router had accepted the local password). A try with no
// store_unavailable record is not a result.
func l100WhoRefused(recs []string) string {
	var redeem, session string
	for _, r := range recs {
		switch {
		case strings.HasPrefix(r, "redeem ") && strings.Contains(r, "store_unavailable") && redeem == "":
			redeem = r
		case strings.HasPrefix(r, "authorize_session ") && session == "":
			session = r
		}
	}
	switch {
	case redeem == "":
		return "no redeem record with store_unavailable: this try is not a result, the router may have answered by itself"
	case session == "":
		return "port49 recorded " + redeem + " and no authorize_session: the login itself was refused"
	}
	if strings.Contains(session, "method local") {
		return "port49 recorded " + redeem + ", then " + session + ": the router took the local password and port49 answered the exec request"
	}
	return "port49 recorded " + redeem + ", then " + session + ": the router asked for the exec session and port49 refused it (the method is not local, so this does not show the router took the password)"
}
