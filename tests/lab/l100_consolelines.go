//go:build lab

package lab

import (
	"fmt"
	"strings"
	"time"
)

// The console lines test (TestL100ConsoleLines): the shipped file plus a list of its own for the console. The lines are
// candidates, written down in the test only; nothing in deploy/ or the docs changes until a decision has been made on what they
// measure. They are documented by Cisco for other XR platforms and releases and read here only as search summaries; whether XRd
// 26.1.1 takes all three on `line console` is what the first step asks the router.
var l100ConsoleLines = []string{
	"aaa authentication login CONSOLE local",
	"aaa authorization exec CONSOLE local",
	"aaa authorization commands CONSOLE local",
	"!",
	"line console",
	" login authentication CONSOLE",
	" authorization exec CONSOLE",
	" authorization commands CONSOLE",
	"!",
}

// l100ConsoleBackOut takes them out again in one commit. It does not remove `line console` itself, which may carry other settings.
var l100ConsoleBackOut = []string{
	"line console",
	" no login authentication CONSOLE",
	" no authorization exec CONSOLE",
	" no authorization commands CONSOLE",
	"!",
	"no aaa authentication login CONSOLE local",
	"no aaa authorization exec CONSOLE local",
	"no aaa authorization commands CONSOLE local",
}

// l100HarmlessChange and its undo are the change the console is asked to commit and take back.
const (
	l100HarmlessChange = "domain name l100.example"
	l100HarmlessUndo   = "no domain name l100.example"
)

// cellConsoleLines is one router with the shipped file and the console lines committed, and what the console does with port49d
// answering, answering ERROR and stopped.
func (v *l100Env) cellConsoleLines() {
	c, o := v.begin("L", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	// Ask the router for the form first, with no line ending, and throw the lines away.
	if v.config(c) {
		v.help(c, o, "asking the router", "line console ")
		v.say(c, o, "enter line console", "line console", 30*time.Second)
		v.help(c, o, "asking the router, in line console", "login authentication ")
		v.help(c, o, "asking the router, in line console", "authorization ")
		v.xrEnd(c, o)
	}
	all := append(append([]string(nil), v.lines...), l100ConsoleLines...)
	if !v.commitFile(c, o, all) {
		v.finishCell(c, o)
		return
	}
	commit := o.lastStep()
	o.Facts = append(o.Facts, "the shipped file and the console lines were committed: the commit was "+v.stepVerdict(commit))
	if v.failIf(c, o, v.stepVerdict(commit) == "accepted", "commit_not_accepted: nothing was applied to ask about") {
		return
	}
	v.xrEnd(c, o)
	c.Close()
	v.consoleLinesTry(o, "port49d answering", true)
	if v.x.enter("error") {
		o.Port49d = "answering ERROR"
		v.consoleLinesTry(o, "port49d answering ERROR", false)
	} else {
		o.Facts = append(o.Facts, "port49d answering ERROR: NOT MEASURED, port49d could not be made to answer ERROR")
	}
	if err := v.l.stopDaemon(); err != nil {
		o.Facts = append(o.Facts, "port49d could not be stopped: "+v.x.say(err.Error()))
		v.finishCell(nil, o)
		return
	}
	o.Port49d = "stopped"
	v.consoleLinesTry(o, "port49d stopped", false)
	v.consoleLinesBackOut(o)
	v.finishCell(nil, o)
}

// consoleLinesTry is one state of port49d. A new break-glass SSH login comes first: its port49 record proves port49d's state (a
// denial when answering, store_unavailable on ERROR) and shows that SSH is unchanged by the console lines. Then the console:
// login, `show version`, `configure`, a harmless change, `commit`, the change taken back and committed. Success on the console
// means no port49 record from the console; the cell counts them.
func (v *l100Env) consoleLinesTry(o *l100Obs, state string, withPort49User bool) {
	off := v.l.mark()
	nc, err := v.l.sshCLI(breakglassUser, breakglassPassword)
	result := "session"
	if err != nil {
		result = "no session"
	}
	time.Sleep(l98Settle)
	var recs []string
	if o.Port49d != "stopped" {
		recs = v.l100Records(off)
	}
	if nc != nil {
		nc.Close()
	}
	o.Steps = append(o.Steps, l100Step{Label: state + ": a new break-glass login over SSH", Said: result, Records: recs, Answered: true})
	proof := "no record is expected with port49d stopped"
	switch state {
	case "port49d answering":
		proof = map[bool]string{true: "port49d's state is proved by a denial record", false: "NO denial record: port49d's state is NOT PROVED"}[hasRecordWith(recs, "redeem deny")]
	case "port49d answering ERROR":
		proof = map[bool]string{true: "port49d's state is proved by a store_unavailable record", false: "NO store_unavailable record: port49d's state is NOT PROVED"}[hasRecordWith(recs, "store_unavailable")]
	}
	o.Facts = append(o.Facts, fmt.Sprintf("%s: break-glass over SSH: %s; %s", state, result, proof))

	before := len(o.Steps)
	got := v.consoleStep(o, "console lines, "+state, false, l100Probe, "configure", l100HarmlessChange, "commit", l100HarmlessUndo, "commit")
	o.Facts = append(o.Facts, fmt.Sprintf("%s: break-glass on the console: %s; commands on the console: %s; port49 records from the console: %d", state, got, v.consoleVerdicts(o, before), v.consoleRecords(o, before)))
	if !withPort49User {
		return
	}
	user, secret := v.l.nextLogin(v.t)
	v.n.addSecret(secret)
	addRunSecret(secret)
	v.conUser, v.conPass = user, secret
	before = len(o.Steps)
	got = v.consoleStep(o, "console lines, "+state+", a port49 user", false, l100Probe)
	v.conUser, v.conPass = "", ""
	o.Facts = append(o.Facts, fmt.Sprintf("%s: a port49 user's token on the console: %s; port49 records from the console: %d", state, got, v.consoleRecords(o, before)))
}

func hasRecordWith(recs []string, word string) bool {
	for _, r := range recs {
		if strings.Contains(r, word) {
			return true
		}
	}
	return false
}

// consoleRecords counts the port49 records, since step from, that name the console as where the session came from.
func (v *l100Env) consoleRecords(o *l100Obs, from int) int {
	n := 0
	for _, st := range o.Steps[from:] {
		for _, r := range st.Records {
			if strings.Contains(r, "rem_addr console") {
				n++
			}
		}
	}
	return n
}

// consoleVerdicts says how each command typed on the console in the steps since from was answered.
func (v *l100Env) consoleVerdicts(o *l100Obs, from int) string {
	var parts []string
	for _, st := range o.Steps[from:] {
		if strings.HasSuffix(st.Label, ": on the console") {
			parts = append(parts, "`"+st.Cmd+"` "+v.stepVerdict(st))
		}
	}
	if len(parts) == 0 {
		return "none typed"
	}
	return strings.Join(parts, ", ")
}

// consoleLinesBackOut takes the lines out on the console with port49d stopped, in one commit, and reads the config back over SSH.
func (v *l100Env) consoleLinesBackOut(o *l100Obs) {
	cmds := append([]string{"configure"}, l100ConsoleBackOut...)
	cmds = append(cmds, "commit")
	before := len(o.Steps)
	got := v.consoleStep(o, "back-out on the console, port49d stopped", false, cmds...)
	o.Facts = append(o.Facts, fmt.Sprintf("the back-out on the console, port49d stopped: %s; %s", got, v.consoleVerdicts(o, before)))
	nc, err := v.open()
	if err != nil {
		o.Facts = append(o.Facts, "after the back-out no break-glass SSH session could be opened: "+v.x.say(err.Error()))
		return
	}
	defer nc.Close()
	raw, ok := v.readRaw(nc)
	if !ok {
		o.Facts = append(o.Facts, "the config could not be read back after the back-out")
		return
	}
	o.Facts = append(o.Facts, fmt.Sprintf("after the back-out, read over SSH: console list still in the config: %v; the shipped file's lines: %s", strings.Contains(raw, "CONSOLE"), v.stateOf(raw)))
}

// finishConsoleLines is the note of the console lines test.
func (v *l100Env) finishConsoleLines() {
	v.noteCells()
	v.n.fact("This note is the console lines test (TestL100ConsoleLines): the shipped XR file plus a list of its own for the console, as candidate lines kept in the test only. They are documented by Cisco for other XR platforms and releases; nothing here says what they do on a hardware router, and nothing in deploy/ or the docs changes on this result alone.")
	v.n.fact("A console that works with no port49 record from it (`port49 records from the console: 0`) means port49 was not asked. A console record for the login or the commands means the lists reached port49.")
}
