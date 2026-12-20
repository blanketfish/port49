//go:build lab

package lab

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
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

// l100OldNXOrder is the file as it shipped until 2026-12-19: `aaa authorization config-commands`, then `aaa accounting`. The cells
// before D paste this order whatever the file in the tree has, so that the loss of the accounting line stays measurable.
func l100OldNXOrder(lines []string) []string {
	acc, cfg := -1, -1
	for i, ln := range lines {
		switch t := strings.TrimSpace(ln); {
		case strings.HasPrefix(t, "aaa accounting "):
			acc = i
		case strings.HasPrefix(t, "aaa authorization config-commands "):
			cfg = i
		}
	}
	if acc < 0 || cfg < 0 || cfg < acc {
		return append([]string(nil), lines...)
	}
	out := append([]string(nil), lines[:acc]...)
	out = append(out, lines[acc+1:cfg+1]...)
	out = append(out, lines[acc])
	return append(out, lines[cfg+1:]...)
}

// shippedLines is the file in the order the cells before D paste.
func (v *l100Env) shippedLines() []string {
	if v.fileOrder { // a test of a switch that accepts every line pastes the file as it stands
		return append([]string(nil), v.lines...)
	}
	return l100OldNXOrder(v.lines)
}

// l100NXOrderD is the file in the order D of the plan: the accounting line before `config-commands`, and `config-commands` last
// of the three. Since 2026-12-19 the file ships with accounting first, so for the shipped order this is a no-op; the cells before D
// paste l100OldNXOrder instead. Lines (or comments) that are not those two stay where they are.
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

// l100SaveWait is how long a save is given before it counts as unanswered.
var l100SaveWait = 180 * time.Second

// save types the save command and records what came of it.
func (v *l100Env) save(c *cliConn, o *l100Obs, label string) l100Step {
	return v.say(c, o, label, "copy running-config startup-config", l100SaveWait)
}

// saved is whether a save step was accepted: answered, not denied by port49, and the switch's words are no refusal.
func (v *l100Env) saved(st l100Step) bool { return st.Answered && v.stepVerdict(st) == "accepted" }

// l100Held says in one sentence whether every condition of a cell held, and which did not.
func l100Held(what string, conds []string, held []bool) string {
	var bad []string
	for i, h := range held {
		if !h {
			bad = append(bad, conds[i])
		}
	}
	if len(bad) == 0 {
		return what + ": all " + fmt.Sprint(len(conds)) + " conditions held (" + strings.Join(conds, ", ") + ")"
	}
	return what + ": the conditions did not all hold; missing: " + strings.Join(bad, ", ")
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
	if v.pasteFile(c, o, v.shippedLines()) {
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
	if !v.pasteFile(c, o, v.shippedLines()) {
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
	before, off := len(o.Steps), v.l.mark()
	got := v.consoleStep(o, "after the file, router in the inventory", false, l100Probe)
	o.Facts = append(o.Facts, "break-glass on the console: "+got+"; commands on the console: "+v.consoleVerdicts(o, before)+"; "+v.consoleRecordCount(off))
	v.finishCell(c, o)
}

// nxB is the file as it ships, with the router in the inventory from the start.
func (v *l100Env) nxB() {
	c, o := v.begin("B", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if v.pasteFile(c, o, v.shippedLines()) {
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
	if !v.pasteFile(c, o, v.shippedLines()) {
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
	if r, a, n := o.notAccepted(); r+a+n == 0 {
		o.Facts = append(o.Facts, "nothing to repair: B's paste had no line refused, asked or unanswered, so no second paste was made")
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
	if v.pasteFile(pc, again, v.shippedLines()) {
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
	if r, a, n := o.notAccepted(); r+a+n == 0 {
		o.Facts = append(o.Facts, "nothing to repair: B's paste had no line refused, asked or unanswered, so the inventory was not changed and no second paste was made")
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
	if v.pasteFile(nc, again, v.shippedLines()) {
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
// try at saving (observed), a port49 user saving, and on 10.6 a reload of the switch. It ends with one sentence saying whether
// every condition held: every line accepted, the read-back "all", a port49 user's login and a port49 user's save.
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
	r, a, n := o.notAccepted()
	state, who := v.readAny(c, o, "read back")
	o.Facts = append(o.Facts, "the config read back by "+who+": "+state)
	st := v.save(c, o, "break-glass: save")
	o.Facts = append(o.Facts, "break-glass's try at saving was answered: "+v.stepVerdict(st)+map[bool]string{true: " (port49 recorded a denial)"}[st.denied()])
	conds := []string{"every line accepted", "the config read back as all", "a port49 user logged in", "a port49 user's save accepted"}
	held := []bool{r+a+n == 0, state == "all", false, false}
	defer func() {
		o.Facts = append(o.Facts, l100Held("order D", conds, held))
		o.OK = held[0] && held[1] && held[2] && held[3]
		v.finishCell(c, o)
	}()
	pc, user, missing := v.portUser(l100PortUserWithin)
	if pc == nil {
		o.Steps = append(o.Steps, l100Step{Label: "port49 user", Said: "no session: " + missing})
		o.Facts = append(o.Facts, "no port49 user could log in")
		return
	}
	defer pc.Close()
	held[2] = true
	v.say(pc, o, "port49 user ("+user+")", l100Probe, 60*time.Second)
	st = v.save(pc, o, "port49 user: save")
	held[3] = v.saved(st)
	o.Facts = append(o.Facts, "a port49 user's save was answered: "+v.stepVerdict(st))
	if v.sel == "nxos106" && held[3] {
		pc.Close()
		o.Facts = append(o.Facts, v.reloadCheck(o))
	} else if v.sel != "nxos106" {
		o.Facts = append(o.Facts, "the reload check is made once, on 10.6; this image's claim is \"saved\"")
	}
}

// l100ReloadDown and l100ReloadUp are how long the cell waits for the switch to stop serving SSH authentication and to serve it
// again.
var (
	l100ReloadDown   = 90 * time.Second
	l100ReloadUp     = 20 * time.Minute
	l100ReloadPoll   = 5 * time.Second
	l100ReloadSettle = 60 * time.Second // SSH answers before the AAA lists are loaded
	// l100ReloadSlack is how much longer than the time since `reload` was typed an uptime may be and still count as a restart
	// (the uptime counts from a moment before the reload was typed, or from the kernel start).
	l100ReloadSlack = 2 * time.Minute
	// l100Serves says whether the switch is serving SSH authentication: a break-glass login worked, or authentication ran to a
	// rejection. An open TCP port proves nothing, since the container forwards port 22 from its start. A test replaces it.
	l100Serves = func(v *l100Env) bool {
		c, err := v.l.dial(breakglassUser, breakglassPassword, 15*time.Second)
		if err == nil {
			c.Close()
			return true
		}
		return isAuthRejection(err)
	}
)

var l100UptimeRE = regexp.MustCompile(`(?i)uptime is\s+(\d+)\s+day\(s\),\s+(\d+)\s+hour\(s\),\s+(\d+)\s+minute\(s\)(?:,\s+(\d+)\s+second\(s\))?`)

// l100Uptime reads the kernel uptime out of `show version`.
func l100Uptime(text string) (time.Duration, bool) {
	m := l100UptimeRE.FindStringSubmatch(text)
	if m == nil {
		return 0, false
	}
	n := func(s string) time.Duration {
		x, _ := strconv.Atoi(s)
		return time.Duration(x)
	}
	return n(m[1])*24*time.Hour + n(m[2])*time.Hour + n(m[3])*time.Minute + n(m[4])*time.Second, true
}

// reloadCheck reloads the switch once the config is saved, waits for it, and then looks at what came back: the lines, with
// port49d stopped, and a port49 user's login. The reload is typed by break-glass with port49d stopped: the lab's authorizer
// denies `reload` to every user (deny_prefixes in tests/lab/port49d-lab.yaml), so a port49 user could not type it. The switch
// counts as back only when a break-glass login worked after it and `show version` shows an uptime of minutes; an open port 22
// proves nothing. If any of that fails the sentence says so and the claim stays "saved".
func (v *l100Env) reloadCheck(o *l100Obs) string {
	if err := v.l.stopDaemon(); err != nil {
		return "port49d could not be stopped for the reload: " + v.x.say(err.Error()) + "; the claim stays \"saved\""
	}
	o.Port49d = "stopped"
	if !v.bootOK {
		return "no reload was made: the lab could not prove the boot variable on this switch (see the preparation steps), and a switch without one stops at the boot loader: the claim stays \"saved\""
	}
	pc, err := v.open()
	if err != nil {
		return "no break-glass session with port49d stopped to type `reload` in: " + v.x.say(err.Error()) + "; the claim stays \"saved\""
	}
	defer pc.Close()
	// The uptime before the reload is what the one after is compared with: a switch that is new may show a few minutes without
	// having restarted.
	pre := v.say(pc, o, "before the reload: show version", l100Probe, 60*time.Second)
	before, okBefore := l100Uptime(pre.Said)
	if !okBefore {
		return "the uptime before the reload could not be read from `show version`, so a reload could not be proved and was not made: the claim stays \"saved\""
	}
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
	typed := time.Now()
	// Down, then up.
	sawDown := false
	end := time.Now().Add(l100ReloadDown)
	for time.Now().Before(end) {
		if !l100Serves(v) {
			sawDown = true
			break
		}
		time.Sleep(l100ReloadPoll)
	}
	up := time.Now().Add(l100ReloadUp)
	for time.Now().Before(up) && !l100Serves(v) {
		sawDown = true
		time.Sleep(l100ReloadPoll)
	}
	downFact := "SSH authentication stopped answering after the reload"
	if !sawDown {
		downFact = "SSH authentication never stopped answering within " + l100ReloadDown.String() + " (uptime decides)"
	}
	time.Sleep(l100ReloadSettle)
	var nc *cliConn
	for time.Now().Before(up) {
		if nc, err = v.open(); err == nil {
			break
		}
		time.Sleep(l100ReloadPoll)
	}
	if nc == nil {
		return downFact + "; no break-glass login worked within " + l100ReloadUp.String() + " of the reload" + v.nxSerialLook() + ": the claim stays \"saved\""
	}
	ver := v.say(nc, o, "after the reload: show version", l100Probe, 60*time.Second)
	up2, ok := l100Uptime(ver.Said)
	since := time.Since(typed)
	if !ok || up2 >= before || up2 > since+l100ReloadSlack {
		nc.Close()
		why := "its uptime could not be read"
		if ok {
			why = "its uptime is " + up2.Round(time.Second).String() + " after " + since.Round(time.Second).String() + " since `reload` was typed, and was " + before.Round(time.Second).String() + " before it"
		}
		return downFact + "; the switch cannot be shown to have restarted (" + why + "): the claim stays \"saved\""
	}
	read := "after the reload (uptime " + up2.Round(time.Second).String() + ", it was " + before.Round(time.Second).String() + " before; " + downFact + "), with port49d stopped, break-glass read the config: " + v.readConfig(nc, o, "read back after the reload")
	nc.Close()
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

// nxF is the whole file, comments included, in one write, in the order the run chose. A port49 user then logs in and saves; one
// sentence says whether every condition held.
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
	conds := []string{"the write accepted", "the config read back as all", "a port49 user logged in", "a port49 user's save accepted"}
	held := []bool{false, false, false, false}
	if len(o.Lines) > 0 {
		held[0] = o.Lines[0].Verdict == "accepted"
	}
	state, who := v.readAny(c, o, "read back")
	o.Facts = append(o.Facts, "the config read back by "+who+": "+state)
	held[1] = state == "all"
	if pc, user, missing := v.portUser(l100PortUserWithin); pc != nil {
		held[2] = true
		v.say(pc, o, "port49 user ("+user+")", l100Probe, 60*time.Second)
		st := v.save(pc, o, "port49 user: save")
		held[3] = v.saved(st)
		o.Facts = append(o.Facts, "a port49 user's save was answered: "+v.stepVerdict(st))
		pc.Close()
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "port49 user", Said: "no session: " + missing})
	}
	o.Facts = append(o.Facts, l100Held("one write", conds, held))
	v.finishCell(c, o)
}

// nxStop is a paste in order D that stopped after n lines, and what can be done at that place: a new break-glass login over SSH
// and on the console with port49d up, stopped and answering ERROR (the lab's fault switch), a port49 user, and (at the login
// list) whether a new break-glass SSH login gets a session while the pasting session goes on. The file sets no list of its
// own for the console, so whether port49 was asked about the login, and about the commands typed there, is in the records of the
// console steps.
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
	v.stopSurvey(o, "port49d up")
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
	v.stopSurvey(o, "port49d stopped")
	// The 3am case: port49d is up and its store is down, so it answers ERROR.
	f := v.l87Daemon()
	f.set(v.t, "store_unavailable")
	o.Port49d = "answering ERROR"
	v.stopSurvey(o, "port49d answering ERROR")
	v.finishCell(c, o)
}

// stopSurvey is a new break-glass SSH login and the console login, with port49d in the state the label names. With the fault on,
// the SSH login counts only with its own `store_unavailable` record. "No session" is what a login that got none is called; it
// says whether port49 recorded a denial, since a timeout is not a refusal.
func (v *l100Env) stopSurvey(o *l100Obs, label string) { v.stopSurveyWith(o, label, l100Probe) }

// stopSurveyWith is stopSurvey with the commands typed on the console.
func (v *l100Env) stopSurveyWith(o *l100Obs, label string, cmds ...string) {
	if strings.HasSuffix(label, "ERROR") {
		o.Facts = append(o.Facts, label+": a new break-glass SSH login: "+v.sshOnErrorNX(o, label))
	} else {
		off := v.l.mark()
		nc, err := v.open()
		var recs []string
		if o.Port49d != "stopped" {
			time.Sleep(l98Settle)
			recs = v.l100Records(off)
		}
		if err == nil {
			st := v.say(nc, o, label+": a new break-glass login over SSH", l100Probe, 60*time.Second)
			nc.Close()
			o.Facts = append(o.Facts, label+": a new break-glass SSH login: a session; `"+l100Probe+"` "+v.stepVerdict(st)+map[bool]string{true: " (port49 recorded a denial)"}[st.denied()])
		} else {
			o.Steps = append(o.Steps, l100Step{Label: label + ": a new break-glass login over SSH", Said: "no session: " + v.x.say(err.Error()), Records: recs})
			denial := "port49 recorded nothing"
			if len(recs) > 0 {
				denial = "port49 recorded " + strings.Join(recs, ", ")
			}
			o.Facts = append(o.Facts, label+": a new break-glass SSH login: no session ("+denial+")")
		}
	}
	before, off := len(o.Steps), v.l.mark()
	got := v.consoleStep(o, label, false, cmds...)
	o.Facts = append(o.Facts, label+": break-glass on the console: "+got+"; commands on the console: "+v.consoleVerdicts(o, before)+"; "+v.consoleRecordCount(off))
}

// sshOnErrorNX is break-glass over SSH with the fault on, on NX-OS: the login lands (port49 is asked about the commands, not the
// exec session), so the command is the question. The try is repeated until it has its own `store_unavailable` redeem record. A
// session is never called refused.
func (v *l100Env) sshOnErrorNX(o *l100Obs, label string) string {
	end := time.Now().Add(l100RefusalWithin)
	for {
		off := v.l.mark()
		c, err := v.l.sshCLI(breakglassUser, breakglassPassword)
		if err == nil {
			c, err = v.l100NXArrive(c)
		}
		time.Sleep(l98Settle)
		recs := v.l100Records(off)
		own := false
		for _, r := range recs {
			own = own || (strings.HasPrefix(r, "redeem ") && strings.Contains(r, "store_unavailable"))
		}
		if !own && time.Now().Before(end) {
			if c != nil {
				c.Close()
			}
			time.Sleep(l100ProbeEvery)
			continue
		}
		ownTxt := "with its own store_unavailable record"
		if !own {
			ownTxt = "WITHOUT a store_unavailable record, so not a result"
		}
		if err != nil {
			o.Steps = append(o.Steps, l100Step{Label: label + ": a new break-glass login over SSH", Said: "no session: " + l100MaskPool(v.n.mask(v.x.say(err.Error()))), Records: recs, Answered: true})
			return "no session, " + ownTxt + "; port49 recorded " + strings.Join(recs, ", ")
		}
		o.Steps = append(o.Steps, l100Step{Label: label + ": a new break-glass login over SSH", Said: "session", Records: recs, Answered: true})
		st := v.say(c, o, label+": a command on that session", l100Probe, 60*time.Second)
		c.Close()
		return "a session, " + ownTxt + "; `" + l100Probe + "` " + v.stepVerdict(st) + map[bool]string{true: " (port49 recorded a denial: " + strings.Join(st.Records, ", ") + ")"}[st.denied()]
	}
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
	if _, err := l100NXStops(d); err != nil {
		v.t.Fatalf("INVALID: %v", err)
	}
	if only := l100CellsOnly(); only != nil {
		v.runNXCells(only, d, dRaw)
		return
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
	// The order the later cells use: the shipped one if B took every line, else order D if D passed, else none.
	order, rawOrder, why := v.l100NXChoose(d, dRaw)
	v.orderFact = why
	if order != nil {
		stops, err := l100NXStops(order)
		if err != nil {
			v.t.Fatalf("INVALID: %v", err)
		}
		v.nxF(rawOrder)
		v.nxStop("Stop-login", order, stops["login"])
		v.nxStop("Stop-commands", order, stops["commands"])
		v.nxStop("Stop-config-commands", order, stops["config"])
	} else {
		for _, id := range []string{"F", "Stop-login", "Stop-commands", "Stop-config-commands"} {
			v.cells = append(v.cells, l100Obs{ID: id, Inventory: "in", Port49d: "running", Missing: "not_run: " + why})
		}
	}
	if os.Getenv("PORT49_L100_LINES") == "1" {
		v.nxConsoleList(d)
	}
	v.finish100nx()
}

// l100NXChoose runs D when B did not take every line (or did not run), and says which order F and the stops use.
func (v *l100Env) l100NXChoose(d, dRaw []string) (order, rawOrder []string, why string) {
	b := v.cell100("B")
	if b != nil && b.Missing == "" {
		if r, a, n := b.notAccepted(); r+a+n == 0 {
			v.cells = append(v.cells, l100Obs{ID: "D", Inventory: "in", Port49d: "running", Missing: "not_needed: B ran and had no line refused, asked or unanswered"})
			// The shipped order passed: F and the stops use it. The raw file is v.dRaw untouched.
			return v.shippedLines(), l100OldNXOrder(v.dRaw), "F and the stops use the file in the order B pasted, which B took whole"
		}
	}
	v.nxD(d)
	if dc := v.cell100("D"); dc != nil && dc.Missing == "" {
		if r, a, n := dc.notAccepted(); r+a+n == 0 {
			return d, dRaw, "F and the stops use order D, which took every line"
		}
	}
	return nil, nil, "no order passed: B did not take every line (or did not run) and order D did not run or had a line not accepted"
}

func (v *l100Env) finish100nx() {
	v.noteCells()
	defer v.checkNoSecrets()
	v.n.fact("L100 is observed, not graded: every cell lists the device's words and port49's records, and the entry stays open until a reader has judged them (spec section 15).")
	v.n.fact("The cells before D (C, A, B, B0, B1) paste the file as it shipped until 2026-12-19, with the accounting line after `aaa authorization config-commands`, whatever order the file in the tree has; D and the cells after it paste it with accounting first.")
	v.n.fact("Order D is the file with its accounting line before `aaa authorization config-commands`. The stops are after the login list, after `commands` and after `config-commands`; each is also measured with port49d answering ERROR, by the lab's fault switch. The file sets no list of its own for the console. Whether port49 was asked about a console login, and about the commands typed there, is in the records of each console step.")
	if v.orderFact != "" {
		v.n.fact(v.orderFact + ".")
	}
}

// l100UptimeLine is the line of `show version` that holds the uptime, with its digits as N and nothing else of the switch.
func l100UptimeLine(text string) string {
	for _, ln := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		if strings.Contains(strings.ToLower(ln), "uptime") {
			return regexp.MustCompile(`\d+`).ReplaceAllString(strings.Join(strings.Fields(ln), " "), "N")
		}
	}
	return ""
}

// l100UptimeOnce reads the uptime once, right after the first boot, before any cell: the reload check depends on its wording, and
// nobody has read it from this image yet. It writes one log line: readable, or not readable with the shape of the line.
func (v *l100Env) l100UptimeOnce(c *cliConn, o *l100Obs) {
	st := v.say(c, o, "the uptime line, read once after the first boot", l100Probe, 60*time.Second)
	if _, ok := l100Uptime(st.Said); ok {
		v.logf("L100 uptime wording: readable (%s)", l100UptimeLine(st.Said))
		return
	}
	line := l100UptimeLine(st.Said)
	if line == "" {
		line = "no line with the word uptime"
	}
	v.logf("L100 uptime wording: NOT READABLE; the line is: %s", line)
}

// l100CellsOnly is the NX-OS cells PORT49_L100_CELLS names (a comma list of S, C, A, B, B0, B1, D, F, Stop-login, Stop-commands,
// Stop-config-commands), or nil for the whole run.
func l100CellsOnly() map[string]bool {
	raw := strings.TrimSpace(os.Getenv("PORT49_L100_CELLS"))
	if raw == "" {
		return nil
	}
	out := map[string]bool{}
	for _, id := range strings.Split(raw, ",") {
		out[strings.TrimSpace(id)] = true
	}
	return out
}

// runNXCells runs only the cells asked for, in the plan's order, in the order the plan's file gives (order D). It does not stand
// in for the whole run: B's finding decides which order F and the stops use, and C is the control. The note's name says so.
func (v *l100Env) runNXCells(only map[string]bool, d, dRaw []string) {
	v.orderFact = "only the cells named in PORT49_L100_CELLS were run, in order D; the other cells and the control are not part of this note"
	for _, step := range []struct {
		id  string
		run func()
	}{
		{"S", v.nxS}, {"C", v.nxC}, {"A", v.nxA}, {"B", v.nxB}, {"B0", v.nxB0}, {"B1", v.nxB1},
		{"D", func() { v.nxD(d) }}, {"F", func() { v.nxF(dRaw) }},
	} {
		if only[step.id] {
			step.run()
		}
	}
	stops, err := l100NXStops(d)
	if err != nil {
		v.t.Fatalf("INVALID: %v", err)
	}
	for _, id := range []string{"Stop-login", "Stop-commands", "Stop-config-commands"} {
		if only[id] {
			key := strings.TrimPrefix(id, "Stop-")
			if key == "config-commands" {
				key = "config"
			}
			v.nxStop(id, d, stops[key])
		}
	}
	if only["L"] {
		v.nxConsoleList(d)
	}
	v.finish100nx()
}

// l100NXCellNames are the cells PORT49_L100_CELLS may name.
var l100NXCellNames = []string{"S", "C", "A", "B", "B0", "B1", "D", "F", "Stop-login", "Stop-commands", "Stop-config-commands", "L"}

// l100CellsTag checks PORT49_L100_CELLS and says what a partial run is called: "" for the whole run, else "-cells-D" and the like.
// It is an error on XR (which has no such filter), for a name that is not a cell (the names are case-sensitive: a wrong one would
// run nothing and leave an empty note), and for an empty entry.
func l100CellsTag(fam, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if fam != "nxos" {
		return "", fmt.Errorf("PORT49_L100_CELLS is for NX-OS runs; this is an XR run and would ignore it and run everything")
	}
	var names []string
	for _, n := range strings.Split(raw, ",") {
		n = strings.TrimSpace(n)
		ok := false
		for _, v := range l100NXCellNames {
			ok = ok || v == n
		}
		if !ok {
			return "", fmt.Errorf("PORT49_L100_CELLS names %q, which is no cell; the names are %s", n, strings.Join(l100NXCellNames, ", "))
		}
		names = append(names, n)
	}
	return "-cells-" + strings.Join(names, "-"), nil
}

var l100NXImageRE = regexp.MustCompile(`(?i)(?:NXOS|system) image file is:\s*(\S+)`)
var l100NXBinRE = regexp.MustCompile(`\bnxos\S*\.bin\b`)

// l100NXImageName is the NX-OS image's file name (without its directory) from `show version`, or from `dir bootflash:`.
func l100NXImageName(text string) string {
	if m := l100NXImageRE.FindStringSubmatch(text); m != nil {
		p := strings.TrimRight(m[1], ",;")
		return p[strings.LastIndexAny(p, "/:")+1:]
	}
	return l100NXBinRE.FindString(text)
}

// l100BootWait is how long `boot nxos` is given to answer (the switch verifies the image first).
var l100BootWait = 5 * time.Minute

// nxBoot is the lab's own preparation, made by break-glass before the paste: the vrnetlab image starts its first boot with no boot
// variable, and a switch with none stops at the boot loader after a `reload`. It sets `boot nxos bootflash:/<image>`, reads
// `show boot` back, and records the result. It is not part of the file under test and is not counted in its lines.
func (v *l100Env) nxBoot(c *cliConn, o *l100Obs) (answered bool) {
	v.bootOK = false
	note := func(s string) {
		o.Facts = append(o.Facts, "lab preparation: "+s)
		if !v.bootNoted {
			v.bootNoted = true
			v.n.fact("Before every cell the lab sets `boot nxos bootflash:/<image>` itself, by break-glass, and reads `show boot` back: the vrnetlab image starts with no boot variable and stops at the boot loader after a `reload`. It is not part of the file under test and is not counted in its lines. " + s)
		}
	}
	ver := v.say(c, o, "lab preparation: the image file", "show version", 60*time.Second)
	name := l100NXImageName(ver.Said)
	if name == "" {
		dir := v.say(c, o, "lab preparation: the image file, from the flash", "dir bootflash:", 60*time.Second)
		name = l100NXImageName(dir.Said)
	}
	if name == "" {
		note("the image's file name could not be read from `show version` or `dir bootflash:`: no boot variable was set, and no reload is made")
		return true
	}
	path := "bootflash:/" + name
	if !v.l100NXEnterConfig(c) {
		note("no configuration mode to set the boot variable in: no reload is made")
		return true
	}
	// The switch verifies the image before it answers, which can take minutes; with no answer the cell is not measured, because the
	// first lines of the file would be typed into a session that is still busy.
	if st := v.say(c, o, "lab preparation: the boot variable", "boot nxos "+path, l100BootWait); !st.Answered {
		note("`boot nxos` was not answered within " + l100BootWait.String() + ": the cell is NOT MEASURED")
		return false
	}
	v.xrEnd(c, o)
	boot := v.say(c, o, "lab preparation: show boot", "show boot", 60*time.Second)
	if !strings.Contains(boot.Said, name) {
		note("`show boot` does not show " + name + " after `boot nxos`: no reload is made")
		return true
	}
	v.bootOK = true
	note("`show boot` shows " + name)
	return true
}

// nxSerialLook is what the serial console shows when the switch did not come back: whether it stands at the boot loader, and
// otherwise the shape of its last line.
func (v *l100Env) nxSerialLook() string {
	c, err := v.l.consoleCLI()
	if err != nil {
		return " (the serial console could not be opened: " + l100MaskPool(v.n.mask(v.x.say(err.Error()))) + ")"
	}
	defer c.Close()
	if c.in != nil {
		_, _ = c.in.Write([]byte("\r\n")) // a console shows its prompt only when asked
	}
	time.Sleep(l100SerialWait)
	text := l96Clean(c.transcript())
	if strings.Contains(text, "loader >") {
		return " (the serial console shows the switch at the boot loader, `loader >`)"
	}
	last := ""
	for _, ln := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		if t := strings.TrimSpace(ln); t != "" {
			last = t
		}
	}
	if last == "" {
		return " (the serial console showed nothing)"
	}
	return " (the serial console's last line: " + v.n.mask(l100Redact(last)) + ")"
}

// l100SerialWait is how long the serial console is read after the line ending.
var l100SerialWait = 3 * time.Second

// l100NXConsoleList is the candidate line for the NX-OS console. It is the lab's, not the shipped file's.
const l100NXConsoleList = "aaa authentication login console local"

// l100NXConsoleLines is the file with the console line after the login list, where break-glass can still type it.
func l100NXConsoleLines(d []string) ([]string, error) {
	for i, ln := range d {
		if strings.HasPrefix(ln, "aaa authentication login default") {
			out := append(append(append([]string(nil), d[:i+1]...), l100NXConsoleList), d[i+1:]...)
			return out, nil
		}
	}
	return nil, fmt.Errorf("the file has no `aaa authentication login default` line to put the console line after")
}

// l100NXConsoleCmds are what is typed on the console in each state: the probe, then a harmless change in configuration mode, its
// undo, and the save.
var l100NXConsoleCmds = []string{l100Probe, "configure", "ip domain-name l100.example", "no ip domain-name l100.example", "end", "copy running-config startup-config"}

// nxConsoleList is a measurement only: the file with `aaa authentication login console local` after the login list, and what the
// console does with port49d answering, stopped and answering ERROR (login, `show version`, `configure`, a harmless change, the save),
// whether a port49 user's token still gets in on the console, and what the switch's own help says about console lists. Whether the
// line is shipped is not decided by this.
func (v *l100Env) nxConsoleList(d []string) {
	c, o := v.begin("L", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	lines, err := l100NXConsoleLines(d)
	if err != nil {
		v.failIf(c, o, false, "file_not_usable: "+err.Error())
		return
	}
	// The switch's own help comes before any claim.
	if v.config(c) {
		for _, q := range []string{"aaa authentication login ", "aaa authentication login console ", "aaa authorization ", "aaa authorization commands ", "aaa authorization config-commands ", "aaa accounting "} {
			v.help(c, o, "asking the switch", q)
		}
		v.xrEnd(c, o)
	}
	// What the switch says is in force for each list, before the line (the words are shown, not judged).
	v.say(c, o, "before the file: show aaa authentication (break-glass)", "show aaa authentication", 60*time.Second)
	if !v.pasteFile(c, o, lines) {
		v.finishCell(c, o)
		return
	}
	v.linesFact(o)
	o.Facts = append(o.Facts, "the file was pasted in order D with `"+l100NXConsoleList+"` after the login list; that line is the lab's candidate and not part of the shipped file")
	raw, who, ok := v.readAnyRaw(c, o, "read back")
	o.Facts = append(o.Facts, fmt.Sprintf("the config read back by %s (read: %v): the console line is in it: %v; the shipped file's lines: %s", who, ok, strings.Contains(raw, l100NXConsoleList), v.stateOf(raw)))
	if pc, user, missing := v.portUser(l100PortUserWithin); pc != nil {
		v.say(pc, o, "after the file: show aaa authentication (port49 user "+user+")", "show aaa authentication", 60*time.Second)
		pc.Close()
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "after the file: show aaa authentication (a port49 user)", Said: "no session: " + missing})
	}
	o.Facts = append(o.Facts, "on the console the lab types: "+strings.Join(l100NXConsoleCmds, ", "))
	// A port49 user's token first: it is the way in that may still work, and a break-glass session left in configuration mode could
	// make the console unusable for what follows.
	user, secret := v.l.nextLogin(v.t)
	v.secret(secret)
	v.conUser, v.conPass = user, secret
	before, off := len(o.Steps), v.l.mark()
	got := v.consoleStep(o, "port49d answering, a port49 user", false, l100NXConsoleCmds...)
	v.conUser, v.conPass = "", ""
	o.Facts = append(o.Facts, "port49d answering: a port49 user's token on the console: "+got+"; commands on the console: "+v.consoleVerdicts(o, before)+"; "+v.consoleRecordCount(off))
	v.stopSurveyWith(o, "port49d answering", l100NXConsoleCmds...)
	acted := l100ConsoleLineActed(lastStepNamed(o, "port49d answering: break-glass on the console"))
	if err := v.l.stopDaemon(); err != nil {
		o.Facts = append(o.Facts, "port49d could not be stopped: "+v.x.say(err.Error()))
		o.Facts = append(o.Facts, "the console line acted: "+acted)
		v.finishCell(c, o)
		return
	}
	o.Port49d = "stopped"
	if v.conUnproved { // an earlier console session was left in configuration mode: with port49d stopped it can be walked out
		v.conRecover(o)
		o.Facts = append(o.Facts, "an earlier console logout was not proved; with port49d stopped the console was walked out again: "+map[bool]string{true: "not proved either, later console results are NOT MEASURED", false: "proved"}[v.conUnproved])
	}
	v.stopSurveyWith(o, "port49d stopped", l100NXConsoleCmds...)
	f := v.l87Daemon()
	f.set(v.t, "store_unavailable")
	o.Port49d = "answering ERROR"
	v.stopSurveyWith(o, "port49d answering ERROR", l100NXConsoleCmds...)
	o.Facts = append(o.Facts, "the console line acted: "+acted)
	v.finishCell(c, o)
}

// l100ConsoleLineActed says whether the console line did anything, from break-glass's console try with port49d answering and the
// store healthy: "yes" when break-glass got a console session and port49 recorded no `redeem` from the console, "no" when it was
// refused with a `redeem` record, and "not shown" for anything else (no step, a record and a session, a refusal with no record).
func l100ConsoleLineActed(st *l100Step) string {
	if st == nil {
		return "not shown"
	}
	redeem := hasRecordWith(st.Records, "redeem")
	switch {
	case strings.HasPrefix(st.Said, "session") && !redeem:
		return "yes"
	case strings.HasPrefix(st.Said, "refused") && redeem:
		return "no"
	}
	return "not shown"
}

// lastStepNamed is the last step of a cell with that label (a console login that is repeated until a record comes has several).
func lastStepNamed(o *l100Obs, label string) *l100Step {
	for i := len(o.Steps) - 1; i >= 0; i-- {
		if o.Steps[i].Label == label {
			return &o.Steps[i]
		}
	}
	return nil
}
