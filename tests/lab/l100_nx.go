//go:build lab

package lab

import (
	"fmt"
	"net"
	"strings"
	"time"
)

// L100 on NX-OS: the same question as on XR (what happens the first time the shipped file is pasted into a switch with no AAA),
// with what NX-OS does differently: a line applies at once (there is no commit), the config is saved with
// `copy running-config startup-config`, which `aaa authorization commands` covers, and a line may ask a yes/no question. The
// cells are observed, not graded; see l100_xr.go.

// l100NXArrive is a break-glass SSH session taken to where the cells use it: the exec prompt, paging off.
func (v *l98Env) l100NXArrive(c *cliConn) (*cliConn, error) {
	c.prompt = v.node + "#"
	if _, err := c.expect(60*time.Second, c.prompt); err != nil {
		c.Close()
		return nil, err
	}
	_, _ = c.sendExpect("terminal length 0", 30*time.Second, c.prompt)
	return c, nil
}

// l100NXEnterConfig puts a session in configuration mode and says so only when the prompt is a configuration prompt.
func (v *l98Env) l100NXEnterConfig(c *cliConn) bool {
	from := len(c.transcript())
	if c.send("configure terminal") != nil {
		return false
	}
	_, prompt, ok := v.waitPrompt(c, from, 60*time.Second)
	return ok && strings.Contains(prompt, "(config")
}

// l100NXOrderD is the file in the order D of the plan: the accounting line before `config-commands`, and `config-commands` last
// of the three. The file ships `config-commands` before accounting, which is the order the first line that sends configuration
// lines to port49 comes at. Lines (or comments) that are not those two stay where they are.
func l100NXOrderD(lines []string) ([]string, error) {
	acc, cfg := -1, -1
	for i, ln := range lines {
		switch t := strings.TrimSpace(ln); {
		case strings.HasPrefix(t, "aaa accounting "):
			acc = i
		case strings.HasPrefix(t, "aaa authorization config-commands "):
			cfg = i
		}
	}
	if acc < 0 || cfg < 0 {
		return nil, fmt.Errorf("the NX-OS file has no accounting line or no config-commands line to reorder")
	}
	if acc < cfg {
		return append([]string(nil), lines...), nil // already in that order
	}
	out := append([]string(nil), lines[:cfg]...)
	out = append(out, lines[acc])
	out = append(out, lines[cfg:acc]...)
	out = append(out, lines[acc+1:]...)
	return out, nil
}

// l100NXStops are the three places a paste stops in order D: after the login list, after `commands`, after `config-commands`.
// Each is the number of lines of the file (in order D, comments left out) that have been typed.
func l100NXStops(d []string) (map[string]int, error) {
	idx := func(prefix string) (int, error) {
		for i, ln := range d {
			if strings.HasPrefix(strings.TrimSpace(ln), prefix) {
				return i + 1, nil
			}
		}
		return 0, fmt.Errorf("the NX-OS file has no %q line", prefix)
	}
	var err error
	stops := map[string]int{}
	for id, prefix := range map[string]string{"login": "aaa authentication login ", "commands": "aaa authorization commands ", "config": "aaa authorization config-commands "} {
		var n int
		if n, err = idx(prefix); err != nil {
			return nil, err
		}
		stops[id] = n
	}
	return stops, nil
}

// save types the save command and records what came of it.
func (v *l100Env) save(c *cliConn, o *l100Obs, label string) l100Step {
	return v.say(c, o, label, "copy running-config startup-config", 180*time.Second)
}

// readAny reads the running config by the pasting session, a new break-glass login or a port49 user, and returns what stateOf
// says of it and who read.
func (v *l100Env) readAny(c *cliConn, o *l100Obs, label string) (state, who string) {
	raw, who, ok := v.readAnyRaw(c, o, label)
	if !ok {
		return "unknown", who
	}
	return v.stateOf(raw), who
}

// pasteFile pastes lines in configuration mode and leaves it.
func (v *l100Env) pasteFile(c *cliConn, o *l100Obs, lines []string) bool {
	if !v.config(c) {
		o.Missing = "no_configuration_mode"
		return false
	}
	v.pasteLines(c, o, lines)
	v.xrEnd(c, o)
	return true
}

// notAccepted counts the lines of the cell that were not accepted, by verdict.
func (o *l100Obs) notAccepted() (refused, asked, noAnswer int) {
	for _, l := range o.Lines {
		switch l.Verdict {
		case "refused":
			refused++
		case "asked":
			asked++
		case "no_answer":
			noAnswer++
		}
	}
	return
}

func (v *l100Env) linesFact(o *l100Obs) {
	r, a, n := o.notAccepted()
	o.Facts = append(o.Facts, fmt.Sprintf("of %d lines typed: %d refused, %d asked a question (answered no), %d with no answer", len(o.Lines), r, a, n))
}

// nxC is the control: port49d stopped, the file typed line by line, read back, saved.
func (v *l100Env) nxC() {
	c, o := v.begin("C", true, false)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if v.pasteFile(c, o, v.lines) {
		v.linesFact(o)
		state := v.readConfig(c, o, "read back")
		o.Facts = append(o.Facts, "the config read back: "+state)
		st := v.save(c, o, "save")
		o.Facts = append(o.Facts, "the save was answered: "+v.stepVerdict(st))
		r, a, n := o.notAccepted()
		o.OK = r+a+n == 0 && state == "all" && v.stepVerdict(st) == "accepted"
		if !o.OK {
			o.Facts = append(o.Facts, "the control did not pass: every other cell is NOT MEASURED")
		}
	}
	v.finishCell(c, o)
}

// nxA is the file pasted with the router outside the inventory, saved before it is added, then who can do what.
func (v *l100Env) nxA() {
	c, o := v.begin("A", false, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.pasteFile(c, o, v.lines) {
		v.finishCell(c, o)
		return
	}
	v.linesFact(o)
	st := v.save(c, o, "save before the router is added")
	o.Facts = append(o.Facts, "the save before the router was added was answered: "+v.stepVerdict(st))
	o.Facts = append(o.Facts, "the config read back, router outside the inventory: "+v.readConfig(c, o, "read back"))
	lines, err := v.setInventory(true)
	o.Facts = append(o.Facts, lines...)
	if err != nil {
		o.Missing = "inventory_not_changed: " + err.Error()
		v.finishCell(c, o)
		return
	}
	o.Inventory = v.inv
	tries, result := v.refusalLoop(c, o, l100RefusalWithin)
	o.Facts = append(o.Facts, fmt.Sprintf("after the router joined the inventory, a probe in the pasting session: %s (%d tries)", result, tries))
	st = v.save(c, o, "the pasting session: save")
	o.Facts = append(o.Facts, "break-glass's try at saving in the pasting session was answered: "+v.stepVerdict(st)+map[bool]string{true: " (port49 recorded a denial)"}[st.denied()])
	if pc, user, missing := v.portUser(l100PortUserWithin); pc != nil {
		v.say(pc, o, "port49 user ("+user+")", l100Probe, 60*time.Second)
		st := v.save(pc, o, "port49 user: save")
		o.Facts = append(o.Facts, "a port49 user's save was answered: "+v.stepVerdict(st))
		pc.Close()
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "port49 user", Said: "no session: " + missing})
	}
	if nc, err := v.open(); err == nil {
		v.say(nc, o, "new break-glass login over SSH", l100Probe, 60*time.Second)
		st := v.save(nc, o, "break-glass: save")
		o.Facts = append(o.Facts, "break-glass's try at saving was answered: "+v.stepVerdict(st)+map[bool]string{true: " (port49 recorded a denial)"}[st.denied()])
		nc.Close()
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "new break-glass login over SSH", Said: "no session: " + v.x.say(err.Error())})
	}
	o.Facts = append(o.Facts, "break-glass on the console: "+v.consoleStep(o, "after the file, router in the inventory", true, l100Probe))
	v.finishCell(c, o)
}

// nxB is the file as it ships, with the router in the inventory from the start.
func (v *l100Env) nxB() {
	c, o := v.begin("B", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if v.pasteFile(c, o, v.lines) {
		v.linesFact(o)
		state, who := v.readAny(c, o, "read back")
		o.Facts = append(o.Facts, "the config read back by "+who+": "+state)
	}
	v.finishCell(c, o)
}

// brokenPaste is B's paste on a fresh device: the file as it ships, with the router in the inventory. It returns the session and
// the cell, and how many lines were not accepted.
func (v *l100Env) brokenPaste(id string) (*cliConn, *l100Obs, bool) {
	c, o := v.begin(id, true, true)
	if c == nil {
		return nil, o, false
	}
	if !v.pasteFile(c, o, v.lines) {
		return c, o, false
	}
	v.linesFact(o)
	return c, o, true
}

// nxB0 is B and then the quickest way out: a port49 user who may configure pastes the whole file again and saves.
func (v *l100Env) nxB0() {
	c, o, ok := v.brokenPaste("B0")
	if !ok {
		v.finishCell(c, o)
		return
	}
	pc, user, missing := v.portUser(l100PortUserWithin)
	if pc == nil {
		o.Steps = append(o.Steps, l100Step{Label: "port49 user", Said: "no session: " + missing})
		v.finishCell(c, o)
		return
	}
	defer pc.Close()
	o.Steps = append(o.Steps, l100Step{Label: "port49 user (" + user + ") pastes the whole file again", Answered: true})
	again := &l100Obs{Port49d: o.Port49d}
	if v.pasteFile(pc, again, v.lines) {
		r, a, n := again.notAccepted()
		o.Facts = append(o.Facts, fmt.Sprintf("the port49 user's second paste of %d lines: %d refused, %d asked, %d with no answer", len(again.Lines), r, a, n))
		o.Lines = append(o.Lines, again.Lines...)
		o.Steps = append(o.Steps, again.Steps...)
		o.Facts = append(o.Facts, "the config read back by the port49 user: "+v.readConfig(pc, o, "read back"))
		st := v.save(pc, o, "port49 user: save")
		o.Facts = append(o.Facts, "the port49 user's save was answered: "+v.stepVerdict(st))
	} else {
		o.Facts = append(o.Facts, "the port49 user had no configuration mode: "+again.Missing)
	}
	v.finishCell(c, o)
}

// nxB1 is B and then the second way out: the router leaves the inventory, port49d is restarted, the wait, and break-glass pastes
// the whole file again.
func (v *l100Env) nxB1() {
	c, o, ok := v.brokenPaste("B1")
	if !ok {
		v.finishCell(c, o)
		return
	}
	c.Close()
	lines, err := v.setInventory(false)
	o.Facts = append(o.Facts, lines...)
	if err != nil {
		o.Missing = "inventory_not_changed: " + err.Error()
		v.finishCell(nil, o)
		return
	}
	o.Inventory = v.inv
	o.Facts = append(o.Facts, "waited "+l100InventoryWait.String()+" after the inventory change before the first login")
	time.Sleep(l100InventoryWait)
	nc, err := v.open()
	if err != nil {
		o.Steps = append(o.Steps, l100Step{Label: "break-glass after the router left the inventory", Said: "no session: " + v.x.say(err.Error())})
		v.finishCell(nil, o)
		return
	}
	defer nc.Close()
	again := &l100Obs{Port49d: "running"}
	if v.pasteFile(nc, again, v.lines) {
		r, a, n := again.notAccepted()
		o.Facts = append(o.Facts, fmt.Sprintf("break-glass's second paste of %d lines: %d refused, %d asked, %d with no answer", len(again.Lines), r, a, n))
		o.Lines = append(o.Lines, again.Lines...)
		o.Facts = append(o.Facts, "the config read back: "+v.readConfig(nc, o, "read back"))
		st := v.save(nc, o, "break-glass: save")
		o.Facts = append(o.Facts, "break-glass's save was answered: "+v.stepVerdict(st))
	}
	v.finishCell(nil, o)
}

// nxD is the file in order D, then every way to the finished state: the config read back, a port49 user logging in, break-glass's
// try at saving (observed), a port49 user saving, and on 10.6 a reload of the switch.
func (v *l100Env) nxD(d []string) {
	c, o := v.begin("D", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.pasteFile(c, o, d) {
		v.finishCell(c, o)
		return
	}
	v.linesFact(o)
	state, who := v.readAny(c, o, "read back")
	o.Facts = append(o.Facts, "the config read back by "+who+": "+state)
	st := v.save(c, o, "break-glass: save")
	o.Facts = append(o.Facts, "break-glass's try at saving was answered: "+v.stepVerdict(st)+map[bool]string{true: " (port49 recorded a denial)"}[st.denied()])
	pc, user, missing := v.portUser(l100PortUserWithin)
	if pc == nil {
		o.Steps = append(o.Steps, l100Step{Label: "port49 user", Said: "no session: " + missing})
		o.Facts = append(o.Facts, "no port49 user could log in")
		v.finishCell(c, o)
		return
	}
	defer pc.Close()
	v.say(pc, o, "port49 user ("+user+")", l100Probe, 60*time.Second)
	st = v.save(pc, o, "port49 user: save")
	saved := v.stepVerdict(st) == "accepted" && st.Answered
	o.Facts = append(o.Facts, "a port49 user's save was answered: "+v.stepVerdict(st))
	if v.sel == "nxos106" && saved {
		pc.Close()
		o.Facts = append(o.Facts, v.reloadCheck(o))
	} else if v.sel != "nxos106" {
		o.Facts = append(o.Facts, "the reload check is made once, on 10.6; this image's claim is \"saved\"")
	}
	v.finishCell(c, o)
}

// l100ReloadDown and l100ReloadUp are how long the cell waits for the switch to stop answering and to answer again.
var (
	l100ReloadDown   = 90 * time.Second
	l100ReloadUp     = 20 * time.Minute
	l100ReloadPoll   = 5 * time.Second
	l100ReloadSettle = 60 * time.Second // SSH answers before the AAA lists are loaded
	// l100Reachable says whether the switch's SSH port answers; a test of the harness replaces it.
	l100Reachable = func(addr string) bool {
		c, err := net.DialTimeout("tcp", addr+":22", 5*time.Second)
		if err == nil {
			c.Close()
		}
		return err == nil
	}
)

// reloadCheck reloads the switch once the config is saved, waits for it, and then looks at what came back: the lines, with
// port49d stopped, and a port49 user's login. The reload is typed by break-glass with port49d stopped: the lab's authorizer
// denies `reload` to every user (deny_prefixes in tests/lab/port49d-lab.yaml), so a port49 user could not type it. If the switch
// cannot be reloaded this way the sentence says so and the claim stays "saved".
func (v *l100Env) reloadCheck(o *l100Obs) string {
	if err := v.l.stopDaemon(); err != nil {
		return "port49d could not be stopped for the reload: " + v.x.say(err.Error()) + "; the claim stays \"saved\""
	}
	o.Port49d = "stopped"
	pc, err := v.open()
	if err != nil {
		return "no break-glass session with port49d stopped to type `reload` in: " + v.x.say(err.Error()) + "; the claim stays \"saved\""
	}
	defer pc.Close()
	from := len(pc.transcript())
	if pc.send("reload") != nil {
		return "the reload could not be typed: the session was closed; the claim stays \"saved\""
	}
	if _, _, ok := v.waitPrompt(pc, from, 20*time.Second); !ok {
		// A question (y/n) ends the wait too; anything else is no answer at all.
		o.Steps = append(o.Steps, l100Step{Label: "reload", Cmd: "reload", Said: "no question or prompt within 20 s"})
	}
	seg := l96Clean(pc.transcript()[from:])
	o.Steps = append(o.Steps, l100Step{Label: "reload: the switch said", Cmd: "reload", Said: v.n.mask(l100Redact(strings.Join(strings.Fields(seg), " "))), Answered: true})
	if !strings.Contains(seg, "(y/n)") && !strings.Contains(seg, "(yes/no)") {
		return "`reload` asked nothing and did not start (see the step): the claim stays \"saved\", not \"survives a reload\""
	}
	if c := v.answerReload(pc, strings.Contains(seg, "(yes/no)")); c != nil {
		return c.Error()
	}
	// Down, then up.
	end := time.Now().Add(l100ReloadDown)
	for time.Now().Before(end) && l100Reachable(v.addr) {
		time.Sleep(l100ReloadPoll)
	}
	up := time.Now().Add(l100ReloadUp)
	for time.Now().Before(up) && !l100Reachable(v.addr) {
		time.Sleep(l100ReloadPoll)
	}
	if !l100Reachable(v.addr) {
		return "the switch did not answer on SSH again within " + l100ReloadUp.String() + " of the reload: the claim stays \"saved\""
	}
	time.Sleep(l100ReloadSettle)
	var read string
	if nc, err := v.open(); err != nil {
		read = "break-glass could not log in with port49d stopped: " + v.x.say(err.Error())
	} else {
		read = "after the reload, with port49d stopped, break-glass read the config: " + v.readConfig(nc, o, "read back after the reload")
		nc.Close()
	}
	if _, _, err := v.restartDaemon(); err != nil {
		return read + "; port49d could not be started again: " + v.x.say(err.Error())
	}
	o.Port49d = "running"
	login := "no port49 user could log in after the reload"
	if pc2, user, _ := v.portUser(l100PortUserWithin); pc2 != nil {
		v.say(pc2, o, "after the reload: port49 user ("+user+")", l100Probe, 60*time.Second)
		pc2.Close()
		login = "a port49 user logged in after the reload"
	}
	return read + "; " + login
}

// answerReload answers the reload's question with y (or yes): the cell chose to reload, so this is its own answer, not a
// reflex. It returns an error sentence when the session closed before the answer.
func (v *l100Env) answerReload(pc *cliConn, yesno bool) error {
	word := "y"
	if yesno {
		word = "yes"
	}
	if pc.send(word) != nil {
		return fmt.Errorf("the session was closed before the answer to the reload's question")
	}
	return nil
}

// nxF is the whole file, comments included, in one write, in order D.
func (v *l100Env) nxF(dRaw []string) {
	c, o := v.begin("F", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.config(c) {
		o.Missing = "no_configuration_mode"
		v.finishCell(c, o)
		return
	}
	v.oneWrite(c, o, dRaw)
	v.xrEnd(c, o)
	state, who := v.readAny(c, o, "read back")
	o.Facts = append(o.Facts, "the config read back by "+who+": "+state)
	v.finishCell(c, o)
}

// nxStop is a paste in order D that stopped after n lines, and what can be done at that place: a new break-glass login over SSH
// and on the console with port49d up and stopped, a port49 user, and (at the login list) that a new break-glass SSH login is
// refused while the pasting session goes on.
func (v *l100Env) nxStop(id string, d []string, n int) {
	c, o := v.begin(id, true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	lines := d
	if n < len(lines) {
		lines = lines[:n]
	}
	if !v.pasteFile(c, o, lines) {
		v.finishCell(c, o)
		return
	}
	v.linesFact(o)
	st := v.say(c, o, "the pasting session goes on", l100Probe, 60*time.Second)
	o.Facts = append(o.Facts, "the pasting session, a command after the stop: "+v.stepVerdict(st)+map[bool]string{true: " (port49 recorded a denial)"}[st.denied()])
	if nc, err := v.open(); err == nil {
		v.say(nc, o, "port49d up: a new break-glass login over SSH", l100Probe, 60*time.Second)
		nc.Close()
		o.Facts = append(o.Facts, "port49d up: a new break-glass SSH login was let in")
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "port49d up: a new break-glass login over SSH", Said: "no session: " + v.x.say(err.Error())})
		o.Facts = append(o.Facts, "port49d up: a new break-glass SSH login was refused")
	}
	o.Facts = append(o.Facts, "port49d up: break-glass on the console: "+v.consoleStep(o, "port49d up", true, l100Probe))
	if pc, user, missing := v.portUser(l100PortUserWithin); pc != nil {
		v.say(pc, o, "port49d up: port49 user ("+user+")", l100Probe, 60*time.Second)
		pc.Close()
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "port49d up: port49 user", Said: "no session: " + missing})
	}
	if err := v.l.stopDaemon(); err != nil {
		o.Facts = append(o.Facts, "port49d could not be stopped: "+v.x.say(err.Error()))
		v.finishCell(c, o)
		return
	}
	o.Port49d = "stopped"
	if nc, err := v.open(); err == nil {
		v.say(nc, o, "port49d stopped: a new break-glass login over SSH", l100Probe, 60*time.Second)
		nc.Close()
		o.Facts = append(o.Facts, "port49d stopped: a new break-glass SSH login was let in")
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "port49d stopped: a new break-glass login over SSH", Said: "no session: " + v.x.say(err.Error())})
		o.Facts = append(o.Facts, "port49d stopped: a new break-glass SSH login was refused")
	}
	o.Facts = append(o.Facts, "port49d stopped: break-glass on the console: "+v.consoleStep(o, "port49d stopped", false, l100Probe))
	o.Facts = append(o.Facts, "answering ERROR (the lab's fault switch) is not run in this cell")
	v.finishCell(c, o)
}

// nxS is the console survey on a switch with no AAA.
func (v *l100Env) nxS() {
	c, o := v.begin("S", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	got := v.consoleStep(o, "no AAA yet", false, l100Probe)
	o.Facts = append(o.Facts, "break-glass on the console, no AAA: "+got+"; whether it can run commands there with the lists in is shown by A and the stops")
	if got != "session" {
		o.Missing = "console_not_reached: " + got
	}
	v.finishCell(c, o)
}

// runNX is the NX-OS cells, in the order of the plan.
func (v *l100Env) runNX() {
	d, err := l100NXOrderD(v.lines)
	if err != nil {
		v.t.Fatalf("INVALID: %v", err)
	}
	dRaw, err := l100NXOrderD(v.dRaw)
	if err != nil {
		v.t.Fatalf("INVALID: %v", err)
	}
	stops, err := l100NXStops(d)
	if err != nil {
		v.t.Fatalf("INVALID: %v", err)
	}
	v.nxS()
	v.nxC()
	if c := v.cell100("C"); c == nil || !c.OK {
		v.halt("control_did_not_pass", fmt.Errorf("cell C did not pass (every line accepted, every line read back, the save accepted)"))
	}
	v.nxA()
	v.nxB()
	v.nxB0()
	v.nxB1()
	if b := v.cell100("B"); b != nil {
		if r, a, n := b.notAccepted(); r+a+n > 0 {
			v.nxD(d)
		} else {
			v.cells = append(v.cells, l100Obs{ID: "D", Inventory: "in", Port49d: "running", Missing: "not_needed: B had no line refused, asked or unanswered"})
		}
	}
	v.nxF(dRaw)
	v.nxStop("Stop-login", d, stops["login"])
	v.nxStop("Stop-commands", d, stops["commands"])
	v.nxStop("Stop-config-commands", d, stops["config"])
	v.finish100nx()
}

func (v *l100Env) finish100nx() {
	v.noteCells()
	v.n.fact("L100 is observed, not graded: every cell lists the device's words and port49's records, and the entry stays open until a reader has judged them (spec section 15).")
	v.n.fact("Order D is the file with its accounting line before `aaa authorization config-commands`; the stops are in order D (after the login list, after `commands`, after `config-commands`). The lab's ERROR fault switch is not run on the stops.")
}
