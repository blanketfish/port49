//go:build lab

package lab

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/blanketfish/port49/tests/deviceaaa"
)

// L100 on IOS XR: what happens the first time the shipped file is pasted into a router that has no AAA, with the router
// outside the inventory, inside it, with a bad line, with the session cut, and with `commit confirmed`. Every cell is observed,
// not graded: the harness records the device's words and port49's records, and the note's reader decides. A cell that cannot
// run says why and is NOT MEASURED.
//
// The harness builds on L98's environment (l98Env) with the four hooks of l98_test.go set for XR, and adds what XR has and
// the others do not: a commit that applies the paste, a candidate configuration that a closed session loses, and a question
// at `end` while a change is pending.

const (
	l100Observed    = "OBSERVED"
	l100NotMeasured = "NOT MEASURED"
)

// The waits of a real run; a test of the harness on a fake router shortens them and a lab run never does.
var (
	// l100CommitWait is how long `commit` is given: XR applies a large change in seconds, and a refused one can take longer.
	l100CommitWait = 150 * time.Second
	// l100InventoryWait is how long a cell waits after taking the router out of the inventory before it looks for a way back:
	// XR's TACACS+ client holds on to a server for 24 to 46 s (L88), so a shorter wait would measure that and not the way back.
	l100InventoryWait = 60 * time.Second
	// l100RefusalWithin is how long a cell repeats a probe waiting for port49 to record a refusal, every l100ProbeEvery.
	l100RefusalWithin = 90 * time.Second
	l100ProbeEvery    = 10 * time.Second
	// l100ConfirmTimer is the timer `commit confirmed` is given, and l100ConfirmSlack how long past it the cell waits before it
	// judges.
	l100ConfirmTimer = 120 * time.Second
	l100ConfirmSlack = 45 * time.Second
	// l100PortUserWithin is how long a cell tries for a port49 user's login that port49 records; l100PortUserNoAAA is the same on a
	// router that has no AAA (the bad commit), where no record can come and a long wait would only be a wait.
	l100PortUserWithin = 5 * time.Minute
	l100PortUserNoAAA  = 45 * time.Second
	// l100HelpQuiet is how long a `?` answer must stand still before it is believed to be whole.
	l100HelpQuiet = 1500 * time.Millisecond
	// l100OneWrite is how long the file in one write is given, as L98 gives cell F.
	l100OneWrite = 5 * time.Minute
)

// l100Step is one command the harness typed and what came of it.
type l100Step struct {
	Label   string
	Cmd     string
	Said    string // the device's words, redacted and masked
	Records []string
	// Answered is false when the device said nothing before the wait ended, or the session was closed.
	Answered bool
}

// l100Obs is one cell.
type l100Obs struct {
	ID        string
	Inventory string
	Port49d   string
	Lines     []l98Line
	Steps     []l100Step
	Facts     []string
	Missing   string
}

type l100Env struct {
	*l98Env
	cells []l100Obs
	fam   string // "xr" or "nxos"
}

// newL100 is the environment for XR or NX-OS: L98's, built by hand because L98's constructor renders IOS XE and EOS files.
func newL100(e *l88Env) *l100Env {
	v := &l98Env{l88Env: e, sel: e.l.p.sel, node: e.l.p.node, addr: e.l.p.addr,
		guard: func() error { return labGuardAt(l66StopSentinel, "/", l66DiskFloorMB) }}
	fam := "xr"
	if e.l.p.name == "cisco_nxos" {
		fam = "nxos"
	}
	switch fam {
	case "nxos":
		v.promptOf = l100NXPromptOf
		v.arriveFn = v.l100NXArrive
		v.enterConfig = v.l100NXEnterConfig
		v.answerAsked = v.l100NXAnswerNo
	default:
		v.promptOf = func(seg, node string) (string, string, bool) {
			said, prompt, ok := l100XRPromptOf(seg, node)
			return l100Redact(said), prompt, ok
		}
		v.arriveFn = v.l100Arrive
		v.enterConfig = v.l100EnterConfig
	}
	v.classify = l100Classify(fam)
	ref := l88Refs[e.l.p.name]
	var err error
	if v.lines, err = deviceaaa.Render(ref, "tcp", l88Values(e.l.p, l88Servers), labKeyDefault); err != nil {
		e.t.Fatalf("INVALID: rendering the shipped file: %v", err)
	}
	if v.dRaw, err = deviceaaa.RenderKeepingComments(ref, "tcp", l88Values(e.l.p, l88Servers), labKeyDefault); err != nil {
		e.t.Fatalf("INVALID: rendering the shipped file with its comments: %v", err)
	}
	dir, err := labPrivateSub("l100")
	if err == nil {
		err = os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		e.t.Fatal(err)
	}
	v.invPath, v.cfgPath = filepath.Join(dir, "inventory.yaml"), filepath.Join(dir, "port49d-l100.yaml")
	if err := v.writeConfig(); err != nil {
		e.t.Fatalf("INVALID: %v", err)
	}
	e.l.cfgOverride = v.cfgPath
	v.x = newL96Env(e)
	v.x.curID = "L100"
	return &l100Env{l98Env: v, fam: fam}
}

// l100Arrive is a break-glass SSH session taken to where the cells use it: the XR exec prompt, paging off.
func (v *l98Env) l100Arrive(c *cliConn) (*cliConn, error) {
	c.prompt = v.node + "#"
	if _, err := c.expect(60*time.Second, c.prompt); err != nil {
		c.Close()
		return nil, err
	}
	_, _ = c.sendExpect("terminal length 0", 30*time.Second, c.prompt)
	return c, nil
}

// l100EnterConfig puts a session in configuration mode and says so only when the prompt is a configuration prompt.
func (v *l98Env) l100EnterConfig(c *cliConn) bool {
	from := len(c.transcript())
	if c.send("configure") != nil {
		return false
	}
	_, prompt, ok := v.waitPrompt(c, from, 60*time.Second)
	return ok && strings.Contains(prompt, "(config")
}

// say types one command and records what the device answered and, when port49d is running, what port49 recorded for it.
func (v *l100Env) say(c *cliConn, o *l100Obs, label, cmd string, within time.Duration) l100Step {
	off := v.l.mark()
	from := len(c.transcript())
	st := l100Step{Label: label, Cmd: v.n.mask(l100Redact(cmd))}
	if err := c.send(cmd); err != nil {
		st.Said = "the session was closed"
		o.Steps = append(o.Steps, st)
		return st
	}
	said, _, ok := v.waitPrompt(c, from, within)
	st.Answered = ok
	if ok {
		st.Said = said
	} else {
		st.Said = "no prompt within " + within.String()
	}
	if o.Port49d == "running" {
		time.Sleep(l98Settle)
		st.Records = v.records(off)
	}
	o.Steps = append(o.Steps, st)
	return st
}

// stepVerdict is how a step's answer grades: refused when port49 recorded a denial of it, whatever the device printed (a device
// may say nothing a grading knows), else by the device's words.
func (v *l100Env) stepVerdict(s l100Step) string {
	if s.denied() {
		return "refused"
	}
	return v.classifyLine(s.Said)
}

// asked is whether port49 recorded an authorization of a command for the step: the only proof that port49, and not the router
// by itself, answered it.
func (s l100Step) asked() bool {
	for _, r := range s.Records {
		if strings.HasPrefix(r, "authorize_command") {
			return true
		}
	}
	return false
}

// denied is whether one of the step's records is a denial.
func (s l100Step) denied() bool {
	for _, r := range s.Records {
		if strings.HasPrefix(r, "authorize_command deny") {
			return true
		}
	}
	return false
}

// help types partial and `?` with no line ending: XR answers a `?` at once and leaves the line standing, and a line ending would run
// `commit confirmed` with its default timer. It waits until the answer has stood still for l100HelpQuiet, keeps it, and clears
// the line with Ctrl-U, again with no line ending.
func (v *l100Env) help(c *cliConn, o *l100Obs, label, partial string) {
	from := len(c.transcript())
	st := l100Step{Label: label, Cmd: v.n.mask(l100Redact(partial)) + "?"}
	if _, err := fmt.Fprint(c.in, partial+"?"); err != nil {
		st.Said = "the session was closed"
		o.Steps = append(o.Steps, st)
		return
	}
	last, changed := -1, time.Now()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if n := len(c.transcript()) - from; n != last {
			last, changed = n, time.Now()
		} else if n > 0 && time.Since(changed) >= l100HelpQuiet {
			break
		}
	}
	st.Said = v.n.mask(l100Redact(l96Clean(c.transcript()[from:])))
	st.Answered = last > 0
	_, _ = fmt.Fprint(c.in, "\x15")
	time.Sleep(l100HelpQuiet)
	o.Steps = append(o.Steps, st)
}

// xrEnd leaves configuration mode. With a change pending XR asks whether to commit it (yes/no/cancel); the harness answers no
// and says so: the question and the answer are part of what the cell saw.
func (v *l100Env) xrEnd(c *cliConn, o *l100Obs) {
	from := len(c.transcript())
	if c.send("end") != nil {
		return
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		seg := c.transcript()[from:]
		if strings.Contains(seg, "yes/no/cancel") || strings.Contains(seg, "(yes/no") {
			o.Facts = append(o.Facts, "`end` with a change pending asked: "+strings.Join(strings.Fields(v.n.mask(l100Redact(l96Clean(seg)))), " ")+"; the harness answered no")
			v.say(c, o, "answer to the question at end", "no", 30*time.Second)
			return
		}
		if _, _, ok := v.waitPrompt(c, from, 100*time.Millisecond); ok {
			return
		}
	}
}

// xrShown is the lines of the shipped file the running config shows. XR prints `tacacs-server host A port 49` with its key
// below it, so a host line is matched on the host alone; every other line by its start.
func l100Shown(raw string, lines []string) (missing []string) {
	var have []string
	for _, ln := range strings.Split(strings.ReplaceAll(raw, "\r", ""), "\n") {
		if t := strings.TrimSpace(ln); t != "" {
			have = append(have, t)
		}
	}
	for _, want := range lines {
		w := strings.TrimSpace(want)
		if w == "" || strings.HasPrefix(w, "!") {
			continue
		}
		if strings.HasPrefix(w, "tacacs-server host ") {
			if f := strings.Fields(w); len(f) >= 3 {
				w = "tacacs-server host " + f[2]
			}
		}
		found := false
		for _, h := range have {
			if strings.HasPrefix(h, w) {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, want)
		}
	}
	return missing
}

// readConfig reads the running config over a session: "all" when every line of the file shows, "missing N" otherwise, "none"
// when none of the file's AAA lines shows, "unknown" when the session could not read it. The text itself is never kept.
func (v *l100Env) readConfig(c *cliConn, o *l100Obs, label string) string {
	raw, ok := v.configText(c)
	if !ok {
		o.Steps = append(o.Steps, l100Step{Label: label, Cmd: "show running-config", Said: "could not be read"})
		return "unknown"
	}
	missing := l100Shown(raw, v.lines)
	state := "all"
	switch {
	case len(missing) == len(v.lines):
		state = "none"
	case len(missing) > 0:
		state = fmt.Sprintf("missing %d of %d", len(missing), len(v.lines))
	}
	o.Steps = append(o.Steps, l100Step{Label: label, Cmd: "show running-config", Said: "the file's lines shown: " + state, Answered: true})
	return state
}

// emptyXR proves a fresh router has no AAA. (NX-OS also has no `feature tacacs+`.)
func (v *l100Env) emptyXR(c *cliConn) bool {
	raw, ok := v.configText(c)
	good, why := l98EmptyConfig(raw)
	if good && strings.Contains(raw, "feature tacacs+") {
		good, why = false, "the running config already holds `feature tacacs+`"
	}
	if !ok || !good {
		v.n.fact("the router did not start empty (" + orWhy(why) + "), so the cell is NOT MEASURED")
		return false
	}
	return true
}

// begin deploys a fresh router, stops port49d when asked, opens break-glass and proves the router is empty.
func (v *l100Env) begin(id string, in, running bool) (*cliConn, *l100Obs) {
	o := &l100Obs{ID: id, Port49d: "running"}
	v.t.Logf("lab: cell %s", id)
	skip := func(why string) (*cliConn, *l100Obs) {
		o.Missing = why
		o.Inventory = v.inv
		return nil, o
	}
	if !v.fresh(in) {
		return skip(v.halted)
	}
	o.Inventory = v.inv
	if !running {
		if err := v.l.stopDaemon(); err != nil {
			v.halt("port49d_not_controllable", err)
			return skip(v.halted)
		}
		o.Port49d = "stopped"
	}
	c, err := v.open()
	if err != nil {
		v.halt("no_break_glass_session", err)
		return skip(v.halted)
	}
	if !v.emptyXR(c) {
		c.Close()
		return skip("router_not_empty_at_start")
	}
	return c, o
}

// finishCell closes the session and keeps the cell.
func (v *l100Env) finishCell(c *cliConn, o *l100Obs) {
	if c != nil {
		c.Close()
	}
	v.keepCellRecords(o.ID)
	v.cells = append(v.cells, *o)
	v.logf("cell %s done: %d lines, %d steps%s", o.ID, len(o.Lines), len(o.Steps), map[bool]string{true: ", not measured: " + o.Missing}[o.Missing != ""])
}

// pasteLines types lines in configuration mode, one at a time, and redacts what is kept.
func (v *l100Env) pasteLines(c *cliConn, o *l100Obs, lines []string) {
	tmp := l98Obs{Port49d: o.Port49d}
	v.paste(c, lines, &tmp)
	for i := range tmp.Lines {
		tmp.Lines[i].Text = l100Redact(tmp.Lines[i].Text)
		tmp.Lines[i].Said = l100Redact(tmp.Lines[i].Said)
	}
	o.Lines = append(o.Lines, tmp.Lines...)
}

// portUser logs a port49 user in, with a new token, and returns the session. missing is why there is none.
func (v *l100Env) portUser(within time.Duration) (c *cliConn, user, missing string) {
	user, secret := v.l.nextLogin(v.t)
	v.n.addSecret(secret)
	addRunSecret(secret)
	start := time.Now()
	for {
		off := v.l.mark()
		cc, _, _, err := v.x.sshOpen(user, secret)
		if err == nil {
			recs := v.l.waitForRecords(off, 12*time.Second, func(rs []map[string]any) bool { return redeemFor(rs, user) != nil })
			if redeemFor(recs, user) != nil {
				_, _ = cc.sendExpect("terminal length 0", 30*time.Second, v.node+"#")
				return cc, user, ""
			}
			cc.Close()
		}
		if time.Since(start) > within {
			return nil, user, "no_port49_login"
		}
		time.Sleep(10 * time.Second)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// The cells
// ---------------------------------------------------------------------------------------------------------------------

// commitFile pastes lines in configuration mode and commits them; the commit's words are a step. It returns false when the
// router did not give a configuration mode.
func (v *l100Env) commitFile(c *cliConn, o *l100Obs, lines []string) bool {
	if !v.config(c) {
		o.Missing = "no_configuration_mode"
		return false
	}
	v.pasteLines(c, o, lines)
	v.say(c, o, "commit", "commit", l100CommitWait)
	return true
}

// cellS is the console: XRd's console is the container's own terminal, which the harness does not open, so the cell says so.
func (v *l100Env) cellS() {
	o := &l100Obs{ID: "S", Missing: "xrd_console_not_opened: the harness has no way to read XRd's console (the container's terminal); console statements stay unmeasured"}
	o.Inventory, o.Port49d = v.inv, "running"
	v.finishCell(nil, o)
}

// cellC is the control: the file pasted with port49d stopped, committed, and read back.
func (v *l100Env) cellC() {
	c, o := v.begin("C", true, false)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if v.commitFile(c, o, v.lines) {
		v.xrEnd(c, o)
		st := v.say(c, o, "a command after the commit", "show clock", 60*time.Second)
		o.Facts = append(o.Facts, "after the commit, with port49d stopped, a command was answered: "+map[bool]string{true: "yes", false: "no"}[st.Answered && v.stepVerdict(st) == "accepted"])
		o.Facts = append(o.Facts, "the config read back: "+v.readConfig(c, o, "read back"))
	}
	v.finishCell(c, o)
}

// The three results of the probe that follows the router's joining the inventory.
const (
	l100RefusedWithRecord = "refused_with_record"      // port49 recorded a denial of the probe
	l100RefusedByRouter   = "refused_by_router_itself" // the router refused it in its own words, with no port49 record
	l100RanWithoutRecord  = "ran_without_record"       // the probe ran and port49 recorded nothing for it
)

// refusalLoop repeats a read-only probe until port49 records a refusal of it, for at most within, and says which of the three
// results the last tries gave and how many tries it took. A probe that is answered with no record from port49 is the router
// answering by itself (XR holds a server for 24 to 46 s): the loop goes on, and ends with that result if no record ever comes.
func (v *l100Env) refusalLoop(c *cliConn, o *l100Obs, within time.Duration) (tries int, result string) {
	end := time.Now().Add(within)
	result = l100RanWithoutRecord
	for time.Now().Before(end) {
		tries++
		st := v.say(c, o, fmt.Sprintf("probe %d", tries), "show clock", 60*time.Second)
		switch {
		case st.denied():
			return tries, l100RefusedWithRecord
		case !st.Answered || v.stepVerdict(st) == "refused":
			result = l100RefusedByRouter
		default:
			result = l100RanWithoutRecord
		}
		time.Sleep(l100ProbeEvery)
	}
	return tries, result
}

// afterOutThenIn is cell A and its variants: the file pasted and committed with the router outside the inventory, then the
// router added; what the pasting session, a new break-glass login and a port49 user can then do. attempt is typed in the pasting
// session once port49 has recorded a refusal (A-undo, A-roll); nil for A.
func (v *l100Env) afterOutThenIn(id string, attempt []string) {
	c, o := v.begin(id, false, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.config(c) {
		o.Missing = "no_configuration_mode"
		v.finishCell(c, o)
		return
	}
	v.pasteLines(c, o, v.lines)
	v.say(c, o, "before the commit: the AAA lines in the candidate", "do show running-config aaa", 60*time.Second)
	v.say(c, o, "before the commit: a harmless command", "do show clock", 60*time.Second)
	v.say(c, o, "commit", "commit", l100CommitWait)
	v.xrEnd(c, o)
	v.say(c, o, "after the commit: what the commit changed", "show configuration commit changes last 1", 60*time.Second)
	o.Facts = append(o.Facts, "the config read back, router outside the inventory: "+v.readConfig(c, o, "read back"))
	v.say(c, o, "after the commit: configure again", "configure", 60*time.Second)
	v.xrEnd(c, o)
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
	if result == l100RefusedWithRecord && attempt != nil {
		for i, ln := range attempt {
			v.say(c, o, fmt.Sprintf("attempt %d", i+1), ln, l100CommitWait)
		}
	}
	if nc, err := v.open(); err == nil {
		v.say(nc, o, "new break-glass login", "show clock", 60*time.Second)
		nc.Close()
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "new break-glass login", Said: "no session: " + v.x.say(err.Error())})
	}
	if id == "A" {
		if pc, user, missing := v.portUser(l100PortUserWithin); pc != nil {
			v.say(pc, o, "port49 user ("+user+")", "show clock", 60*time.Second)
			v.say(pc, o, "port49 user: configure", "configure", 60*time.Second)
			pc.Close()
		} else {
			o.Steps = append(o.Steps, l100Step{Label: "port49 user", Said: "no session: " + missing})
		}
	}
	v.finishCell(c, o)
}

// cellB is the shipped order with the router inside the inventory from the start: break-glass pastes it and commits, and then
// nothing but the break-glass session itself and a port49 user are left.
func (v *l100Env) cellB() {
	c, o := v.begin("B", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if v.commitFile(c, o, v.lines) {
		v.xrEnd(c, o)
		st := v.say(c, o, "the pasting session, after the commit", "show clock", 60*time.Second)
		o.Facts = append(o.Facts, fmt.Sprintf("the pasting session was refused by port49 after the commit: %v", st.denied()))
		if nc, err := v.open(); err == nil {
			v.say(nc, o, "new break-glass login", "show clock", 60*time.Second)
			nc.Close()
		} else {
			o.Steps = append(o.Steps, l100Step{Label: "new break-glass login", Said: "no session: " + v.x.say(err.Error())})
		}
		if pc, user, missing := v.portUser(l100PortUserWithin); pc != nil {
			v.say(pc, o, "port49 user ("+user+")", "show clock", 60*time.Second)
			pc.Close()
		} else {
			o.Steps = append(o.Steps, l100Step{Label: "port49 user", Said: "no session: " + missing})
		}
	}
	v.finishCell(c, o)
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

// cellBBad is B with a bad server line. Three views are asked for before the commit, and which one showed the line is a
// result: no command is assumed to.
func (v *l100Env) cellBBad() {
	c, o := v.begin("B-bad", true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.config(c) {
		o.Missing = "no_configuration_mode"
		v.finishCell(c, o)
		return
	}
	v.pasteLines(c, o, v.badLines())
	for _, cmd := range []string{"show configuration", "show configuration failed", "show configuration merge"} {
		v.say(c, o, "before the commit", cmd, 60*time.Second)
	}
	st := v.say(c, o, "commit", "commit", l100CommitWait)
	o.Facts = append(o.Facts, "the commit's answer was read as: "+v.stepVerdict(st))
	v.say(c, o, "after the commit", "show configuration failed", 60*time.Second)
	v.xrEnd(c, o)
	o.Facts = append(o.Facts, "the config read back after the bad commit: "+v.readConfig(c, o, "read back"))
	if st2 := v.say(c, o, "the pasting session, a command", "show clock", 60*time.Second); st2.denied() {
		o.Facts = append(o.Facts, "port49 refused the pasting session after the bad commit")
	}
	if pc, user, missing := v.portUser(l100PortUserNoAAA); pc != nil {
		v.say(pc, o, "port49 user ("+user+")", "show clock", 60*time.Second)
		pc.Close()
	} else {
		o.Steps = append(o.Steps, l100Step{Label: "port49 user", Said: "no session: " + missing})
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
		o.Missing = "no_configuration_mode"
		v.finishCell(c, o)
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
// new break-glass login looks for a session that can undo the file.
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
	v.xrEnd(c, o)
	st := v.say(c, o, "the pasting session, after the commit", "show clock", 60*time.Second)
	o.Facts = append(o.Facts, fmt.Sprintf("the lockout was recorded by port49 (the pasting session refused): %v", st.denied()))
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
	v.say(nc, o, "break-glass after the router left the inventory", "show clock", 60*time.Second)
	if v.config(nc) {
		v.say(nc, o, "undo", "no aaa authorization commands default group port49 local", 60*time.Second)
		v.say(nc, o, "undo: commit", "commit", l100CommitWait)
		v.xrEnd(nc, o)
	}
	v.finishCell(nc, o)
}

// cellF is the whole file, comments included, in one write, then the commit.
func (v *l100Env) cellF() {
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
	v.oneWrite(c, o, v.dRaw)
	v.say(c, o, "commit", "commit", l100CommitWait)
	v.xrEnd(c, o)
	v.say(c, o, "the pasting session, after the commit", "show clock", 60*time.Second)
	v.finishCell(c, o)
}

// oneWrite sends raw in a single write and waits for the XR configuration prompt to stand still.
func (v *l100Env) oneWrite(c *cliConn, o *l100Obs, raw []string) {
	from := len(c.transcript())
	t0 := time.Now()
	l := l98Line{N: 1, Text: fmt.Sprintf("the whole file, %d lines with its comments, in one write", len(raw))}
	if _, err := fmt.Fprint(c.in, strings.Join(raw, "\n")+"\n"); err != nil {
		l.Verdict = "no_answer"
		o.Lines = append(o.Lines, l)
		return
	}
	re := v.promptRE()
	deadline, last, still := time.Now().Add(l100OneWrite), -1, 0
	for time.Now().Before(deadline) && still < 30 {
		seg := c.transcript()[from:]
		ln := strings.TrimSpace(l96LastLine(seg))
		if len(seg) == last && re.MatchString(ln) {
			still++
		} else {
			still = 0
		}
		last = len(seg)
		time.Sleep(100 * time.Millisecond)
	}
	l.Took = time.Since(t0)
	if still < 30 {
		l.Verdict = "no_answer"
	} else {
		var said []string
		echoed := map[string]bool{}
		for _, ln := range raw {
			echoed[strings.TrimSpace(ln)] = true
		}
		for _, ln := range strings.Split(strings.ReplaceAll(l96Clean(c.transcript()[from:]), "\r", ""), "\n") {
			t := strings.TrimSpace(ln)
			if t == "" || echoed[t] || re.MatchString(t) || strings.HasPrefix(t, "!") {
				continue
			}
			said = append(said, t)
		}
		l.Said = v.n.mask(l100Redact(strings.Join(said, " / ")))
		l.Verdict = v.classifyLine(l.Said)
	}
	o.Lines = append(o.Lines, l)
}

// cellE is `commit confirmed` on a router that is in the inventory: the file is pasted and committed with a timer, and what
// happens when nobody, the pasting session, a port49 user, or a dropped session confirms is judged after the timer by whether
// the AAA lines are still there.
func (v *l100Env) cellE(id string) {
	c, o := v.begin(id, true, true)
	if c == nil {
		v.finishCell(nil, o)
		return
	}
	if !v.config(c) {
		o.Missing = "no_configuration_mode"
		v.finishCell(c, o)
		return
	}
	v.pasteLines(c, o, v.lines)
	if id == "E1" {
		v.help(c, o, "the help for commit confirmed", "commit confirmed ")
	}
	t0 := time.Now()
	v.say(c, o, "commit confirmed", fmt.Sprintf("commit confirmed %d", int(l100ConfirmTimer.Seconds())), l100CommitWait)
	switch id {
	case "E2":
		v.say(c, o, "the pasting session confirms", "commit", l100CommitWait)
	case "E3":
		if pc, user, missing := v.portUser(l100PortUserWithin); pc != nil {
			v.say(pc, o, "port49 user ("+user+"): configure", "configure", 60*time.Second)
			v.say(pc, o, "port49 user: confirm", "commit", l100CommitWait)
			v.say(pc, o, "port49 user: leave", "end", 30*time.Second)
			pc.Close()
		} else {
			o.Steps = append(o.Steps, l100Step{Label: "port49 user", Said: "no session: " + missing})
		}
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

// judgeAAA looks, after the timer, at whether the AAA lines are still on the router. A break-glass login that port49 refuses, or a
// command it refuses, means the lists are on; one that is let in and reads the config shows what is there. When the login itself
// is refused a port49 user reads the config, and the sentence says who read it.
func (v *l100Env) judgeAAA(o *l100Obs) string {
	nc, err := v.open()
	if err != nil {
		o.Steps = append(o.Steps, l100Step{Label: "after the timer: break-glass login", Said: "no session: " + v.x.say(err.Error())})
		pc, user, missing := v.portUser(l100PortUserWithin)
		if pc == nil {
			return "after the timer port49 refuses break-glass's login and no port49 user could be logged in (" + missing + "): the router's state is unknown"
		}
		defer pc.Close()
		v.say(pc, o, "after the timer: port49 user ("+user+")", "show clock", 60*time.Second)
		return "after the timer port49 still refuses break-glass's login: the AAA lines are on the router; a port49 user read the config: " + v.readConfig(pc, o, "read back after the timer")
	}
	defer nc.Close()
	st := v.say(nc, o, "after the timer: a command", "show clock", 60*time.Second)
	if st.denied() {
		return "after the timer port49 still refuses break-glass's commands: the AAA lines are on the router"
	}
	return "after the timer break-glass reads the config: " + v.readConfig(nc, o, "read back after the timer")
}

// run is the cells of the platform, in the order the plan gives.
func (v *l100Env) run() {
	if v.fam == "nxos" {
		v.runNX()
		return
	}
	v.cellS()
	v.cellC()
	if c := v.cell100("C"); c == nil || c.Missing != "" {
		v.halt("control_did_not_run", fmt.Errorf("cell C did not run"))
	}
	v.afterOutThenIn("A", nil)
	v.afterOutThenIn("A-undo", []string{"configure", "no aaa authorization commands default group port49 local", "commit"})
	v.afterOutThenIn("A-roll", []string{"rollback configuration last 1"})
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

// promptRE is a prompt of the node, exec or configuration mode.
func (v *l100Env) promptRE() *regexp.Regexp {
	if v.fam == "nxos" {
		return regexp.MustCompile(`^` + regexp.QuoteMeta(v.node) + `(\(config[A-Za-z0-9_-]*\))?#$`)
	}
	return l100XRPrompt(v.node)
}

func (v *l100Env) cell100(id string) *l100Obs {
	for i := range v.cells {
		if v.cells[i].ID == id {
			return &v.cells[i]
		}
	}
	return nil
}

// ---------------------------------------------------------------------------------------------------------------------
// The note
// ---------------------------------------------------------------------------------------------------------------------

// l100Evidence is the cell's table: the lines it pasted and the steps it took, one per row, in the device's words.
func l100Evidence(o l100Obs) string {
	var parts []string
	if t := l98LineTable(l98Obs{ID: o.ID, Lines: o.Lines}); t != "" {
		parts = append(parts, "pasted: "+t)
	}
	for _, s := range o.Steps {
		w := strings.Join(strings.Fields(s.Said), " ")
		if len(w) > 240 {
			w = w[:240] + "..."
		}
		p := s.Label
		if s.Cmd != "" {
			p += " (`" + s.Cmd + "`)"
		}
		if w != "" {
			p += ": " + w
		}
		if len(s.Records) > 0 {
			p += " [port49: " + strings.Join(s.Records, ", ") + "]"
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, "\n")
}

func (v *l100Env) finish100() {
	v.noteCells()
	v.n.fact("L100 is observed, not graded: every cell lists the device's words and port49's records, and the entry stays open until a reader has judged them (spec section 15).")
	v.n.fact("Not covered: the XRd console (TestL100Console measures it alone), a hardware router, TLS, and the way a router that two port49d servers know of behaves.")
}

// noteCells writes one row per cell.
func (v *l100Env) noteCells() {
	for _, o := range v.cells {
		verdict, what := l100Observed, strings.Join(o.Facts, "; ")
		if o.Missing != "" {
			verdict, what = l100NotMeasured, o.Missing
		}
		if what == "" {
			what = "see the cell's evidence"
		}
		v.n.cell(o.ID, verdict, fmt.Sprintf("router %s the inventory, port49d %s: %s", map[string]string{"in": "in", "out": "outside"}[o.Inventory], o.Port49d, what), l100Evidence(o))
	}
}
