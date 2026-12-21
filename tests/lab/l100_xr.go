//go:build lab

package lab

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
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
	// l100Probe is the harmless command every probe types. The lab's authorizer denies `show clock` to everyone (deny_prefixes
	// in tests/lab/port49d-lab.yaml; L88 cell e measured `show version` permitted and `show clock` denied for the same port49 user),
	// so a probe that used it would show a port49 user locked out and a break-glass refusal could be that rule.
	l100Probe = "show version"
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
	// l100EndWait is how long `end` is given. L103 gives it longer: with no server answering, XR waits for each before it answers.
	l100EndWait = 30 * time.Second
)

// l100Servers are the two server addresses the shipped file is rendered with, and l100Entry the register entry the run writes
// (its guard and its note's title). L103 sets both: its servers are two addresses nothing has.
var (
	l100Servers = l88Servers
	l100Entry   = "L100"
)

// l100Step is one command the harness typed and what came of it.
type l100Step struct {
	Label   string
	Cmd     string
	Said    string // the device's words, redacted and masked
	Prompt  string // the prompt the device ended at
	Records []string
	// Answered is false when the device said nothing before the wait ended, or the session was closed.
	Answered bool
	// Took is from the line typed to the prompt that followed it (read every 100 ms), or from a login's start to its prompt. A
	// cell's evidence shows it only when the cell is timed.
	Took time.Duration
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
	OK        bool  // C and NX-OS C: the control passed
	Timed     bool  // the evidence shows how long each step took (L103)
	off       int64 // the decision log's size when the cell began
}

type l100Env struct {
	*l98Env
	cells []l100Obs
	fam   string // "xr" or "nxos"
	// conUnproved: a console session was not proved logged out, so no later console result is measured.
	conUnproved bool
	// conWantRec is the word a port49 record must hold for a console login to count as seen by port49d; empty means a redeem.
	conWantRec string
	// uptimeRead: the NX-OS uptime line was read once, after the first boot (see l100UptimeOnce).
	uptimeRead bool
	// bootOK: the lab set and read back the NX-OS boot variable on this switch; bootNoted: the note says so once.
	bootOK, bootNoted bool
	// shownConsole is the console records some step has shown (by time and words); a console record in no step is said so.
	shownConsole map[string]bool
	// conUser and conPass, when set, are who logs in on the console in place of break-glass.
	conUser, conPass string
	// conUserWait and conPassWait are how long the last conLogin waited after the name for the password prompt, and after the
	// password for what came next, each less the stillness conWait asks for.
	conUserWait, conPassWait time.Duration
	// conBefore is what the console showed before the login of the last conLogin; conWalked whether it had to end a session first.
	conBefore string
	conWalked bool
	// consoleError is set when the console was tried with port49d answering ERROR.
	consoleError bool
	// afterFresh, when set, runs once the router of a cell is deployed (TestL100ConsoleTLS enrols it for TLS there); false halts.
	afterFresh func() bool
	// fileOrder is for tests only: the NX-OS cells before D paste the file in the order it has, not the old order.
	fileOrder bool
	// enrol, when set, plays the TLS enrolment (a test of the order of the steps).
	enrol func()
	// orderFact says which file order F and the stops used (NX-OS).
	orderFact string
}

// l100Transport is the transport the shipped file is rendered for: plain TCP, or RFC 9887 in TestL100ConsoleTLS (the only test that
// lets PORT49_L88_TLS through).
func l100Transport() string {
	if l88TLSPass() {
		return "tls"
	}
	return "tcp"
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
	if v.lines, err = deviceaaa.Render(ref, l100Transport(), l88Values(e.l.p, l100Servers), labKeyDefault); err != nil {
		e.t.Fatalf("INVALID: rendering the shipped file: %v", err)
	}
	if v.dRaw, err = deviceaaa.RenderKeepingComments(ref, l100Transport(), l88Values(e.l.p, l100Servers), labKeyDefault); err != nil {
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
	v.x.curID = l100Entry
	v.keepGuard = l100KeepGuard
	addRunSecret(breakglassPassword)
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
	t0 := time.Now()
	said, prompt, ok := v.waitPrompt(c, from, within)
	st.Answered, st.Prompt, st.Took = ok, prompt, time.Since(t0)
	if ok {
		st.Said = said
	} else {
		st.Said = "no prompt within " + within.String()
	}
	if o.Port49d != "stopped" {
		time.Sleep(l98Settle)
		st.Records = v.l100Records(off)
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
	if !s.Answered {
		return "no_answer"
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

// denied is whether one of the step's records is a denial of a command, for any reason.
func (s l100Step) denied() bool {
	for _, r := range s.Records {
		if strings.HasPrefix(r, "authorize_command deny") {
			return true
		}
	}
	return false
}

// deniedForTheSession is a denial whose reason is a session port49 holds no context for (`context_missing`): the reason
// break-glass is refused for. A denial by one of the lab's own rules (`no_permit_dominates_deny`) says nothing about the session.
func (s l100Step) deniedForTheSession() bool {
	for _, r := range s.Records {
		if strings.HasPrefix(r, "authorize_command deny context_missing") {
			return true
		}
	}
	return false
}

// deniedByARule is a denial by a rule that names the command, whoever types it.
func (s l100Step) deniedByARule() bool {
	for _, r := range s.Records {
		if strings.HasPrefix(r, "authorize_command deny no_permit_dominates_deny") {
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

// xrEnd leaves configuration mode and says whether the session is out of it. `end` is a step like any other: port49 may refuse
// it once the lists are in, and the session then stays in configuration mode, which the step's prompt shows. With a change
// pending XR asks whether to commit it (yes/no/cancel); the harness answers no, as a step of its own.
func (v *l100Env) xrEnd(c *cliConn, o *l100Obs) bool {
	off := v.l.mark()
	from := len(c.transcript())
	st := l100Step{Label: "end", Cmd: "end"}
	if c.send("end") != nil {
		st.Said = "the session was closed"
		o.Steps = append(o.Steps, st)
		return false
	}
	t0 := time.Now()
	deadline := t0.Add(l100EndWait)
	for time.Now().Before(deadline) {
		seg := c.transcript()[from:]
		if strings.Contains(seg, "yes/no/cancel") || strings.Contains(seg, "(yes/no") {
			st.Said = strings.Join(strings.Fields(v.n.mask(l100Redact(l96Clean(seg)))), " ")
			st.Answered = true
			o.Steps = append(o.Steps, st)
			o.Facts = append(o.Facts, "`end` with a change pending asked a question; the harness answered no")
			v.say(c, o, "answer to the question at end", "no", 30*time.Second)
			return !strings.Contains(l96LastLine(c.transcript()), "(config")
		}
		if said, prompt, ok := v.waitPrompt(c, from, 100*time.Millisecond); ok {
			st.Said, st.Prompt, st.Answered, st.Took = said, prompt, true, time.Since(t0)
			if o.Port49d != "stopped" {
				time.Sleep(l98Settle)
				st.Records = v.l100Records(off)
			}
			o.Steps = append(o.Steps, st)
			if strings.Contains(prompt, "(config") {
				o.Facts = append(o.Facts, "`end` did not leave configuration mode: the prompt stayed "+prompt)
				return false
			}
			return true
		}
	}
	st.Said = "no prompt within " + l100EndWait.String()
	o.Steps = append(o.Steps, st)
	return false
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
	crypto := false
	for _, want := range lines {
		w := strings.TrimSpace(want)
		if w == "" || strings.HasPrefix(w, "!") {
			continue
		}
		// The TLS run: the trustpoint stanzas (`crypto ca ...` and what is under them) are the enrolment's too, and XR may print
		// them in a form of its own. They are not compared; the aaa and tacacs-server lines are.
		if l88TLSPass() {
			if !strings.HasPrefix(want, " ") {
				crypto = strings.HasPrefix(w, "crypto ")
			}
			if crypto {
				continue
			}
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

// inConfig is whether the session's last prompt is a configuration prompt.
func (v *l100Env) inConfig(c *cliConn) bool {
	return strings.Contains(l96LastLine(c.transcript()), "(config")
}

// readRaw reads the running config over a session, with `do` when the session is in configuration mode, and says whether it was
// read. The text goes through the redaction already (the prompt hook) and is never kept by a cell, only judged.
func (v *l100Env) readRaw(c *cliConn) (string, bool) {
	cmd := "show running-config"
	if v.inConfig(c) {
		cmd = "do " + cmd
	}
	from := len(c.transcript())
	if c.send(cmd) != nil {
		return "", false
	}
	said, _, ok := v.waitPrompt(c, from, l98ConfigWait)
	return said, ok && strings.Contains(said, "hostname ")
}

// readConfig reads the running config over a session: "all" when every line of the file shows, "missing N" otherwise, "none"
// when none of the file's AAA lines shows, "unknown" when the session could not read it. The text itself is never kept.
func (v *l100Env) readConfig(c *cliConn, o *l100Obs, label string) string {
	raw, ok := v.readRaw(c)
	if !ok {
		o.Steps = append(o.Steps, l100Step{Label: label, Cmd: "show running-config", Said: "could not be read"})
		return "unknown"
	}
	state := v.stateOf(raw)
	o.Steps = append(o.Steps, l100Step{Label: label, Cmd: "show running-config", Said: "the file's lines shown: " + state, Answered: true})
	return state
}

// stateOf is "all", "none" or "missing N of M" for the file's lines in a config text.
func (v *l100Env) stateOf(raw string) string {
	missing := l100Shown(raw, v.lines)
	switch {
	case len(missing) == len(v.lines):
		return "none"
	case len(missing) > 0:
		// The lines are named (keys are masked): a read-back that is not "all" must say which lines XR did not show.
		return fmt.Sprintf("missing %d of %d: %s", len(missing), len(v.lines), v.n.mask(strings.Join(missing, " / ")))
	}
	return "all"
}

// readAnyRaw reads the running config by the pasting session, then by a new break-glass login, then by a port49 user, and says
// who read it. A session that port49 refuses is not an error: the next way is tried, and each is a step.
func (v *l100Env) readAnyRaw(c *cliConn, o *l100Obs, label string) (raw, who string, ok bool) {
	if c != nil {
		if raw, ok = v.readRaw(c); ok {
			o.Steps = append(o.Steps, l100Step{Label: label + " (the pasting session)", Cmd: "show running-config", Said: "the file's lines shown: " + v.stateOf(raw), Answered: true})
			return raw, "the pasting session", true
		}
		o.Steps = append(o.Steps, l100Step{Label: label + " (the pasting session)", Cmd: "show running-config", Said: "could not be read"})
	}
	if nc, err := v.open(); err == nil {
		raw, ok = v.readRaw(nc)
		nc.Close()
		if ok {
			o.Steps = append(o.Steps, l100Step{Label: label + " (a new break-glass login)", Cmd: "show running-config", Said: "the file's lines shown: " + v.stateOf(raw), Answered: true})
			return raw, "a new break-glass login", true
		}
	}
	pc, user, missing := v.portUser(l100PortUserWithin)
	if pc == nil {
		o.Steps = append(o.Steps, l100Step{Label: label + " (a port49 user)", Said: "no session: " + missing})
		return "", "nobody", false
	}
	defer pc.Close()
	if raw, ok = v.readRaw(pc); ok {
		o.Steps = append(o.Steps, l100Step{Label: label + " (a port49 user " + user + ")", Cmd: "show running-config", Said: "the file's lines shown: " + v.stateOf(raw), Answered: true})
		return raw, "a port49 user", true
	}
	return "", "nobody", false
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
	if v.afterFresh != nil && !v.afterFresh() {
		return skip(v.halted)
	}
	v.conUnproved = false // a new router: an earlier cell's console is gone with the old one
	o.Inventory = v.inv
	o.off = v.l.mark()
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
	if v.fam == "nxos" && !v.uptimeRead {
		v.uptimeRead = true
		v.l100UptimeOnce(c, o)
	}
	if v.fam == "nxos" {
		if !v.nxBoot(c, o) {
			c.Close()
			return skip("boot_variable_not_answered")
		}
	}
	return c, o
}

// finishCell closes the session and keeps the cell.
func (v *l100Env) finishCell(c *cliConn, o *l100Obs) {
	if c != nil {
		c.Close()
	}
	v.consoleRecordFacts(o)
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
	v.secret(secret)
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

// run is the cells of the platform, in the order the plan gives.
func (v *l100Env) run() {
	if v.fam == "nxos" {
		v.runNX()
		return
	}
	v.runXR()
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
		if o.Timed && s.Took > 0 {
			p += fmt.Sprintf(" [took %.1fs]", s.Took.Seconds())
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, "\n")
}

func (v *l100Env) finish100() {
	v.noteCells()
	defer v.checkNoSecrets()
	v.n.fact("L100 is observed, not graded: every cell lists the device's words and port49's records, and the entry stays open until a reader has judged them (spec section 15).")
	v.n.fact("The probe every cell types is `" + l100Probe + "`: the lab's authorizer denies `show clock` to everyone (deny_prefixes in tests/lab/port49d-lab.yaml), so it could not tell a port49 user's access from a rule. Break-glass's refusal counts only with a port49 record whose reason is `context_missing`.")
	v.n.fact("This run does not test the XR block of deploy/device-aaa/policy-platforms.yaml: the lab's authorizer sends priv-lvl=15 itself and reads no policy file. An operator still adds the block before the paste, because without it a port49 user's login works and XR then refuses every command (measured in the qualification run tests/lab/results/QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md).")
	if cells := v.consoleCells(); len(cells) == 0 {
		why := "no cell got a console result"
		if s := v.cell100("S"); s == nil || s.Missing != "" {
			why = "the cell did not run"
			if s != nil {
				why = s.Missing
			}
		}
		v.n.factFirst("The console was NOT MEASURED in this run: " + why + ".")
	} else {
		v.n.factFirst("The console was measured, on XRd 26.1.1 only, in cells " + strings.Join(cells, ", ") + " (`docker attach` to the container's terminal, never `docker exec`); a cell not named gave no console result. Whatever it says is about XRd, not about a hardware router.")
	}
	if v.fam == "xr" && !v.consoleError {
		v.n.fact("The console was not measured while port49d answers ERROR.")
	}
	v.n.fact("Not covered: a hardware router, TLS, and the way a router that two port49d servers know of behaves.")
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

// consoleCells names the cells that got a console result: the console was reached and answered (a session or a refusal).
func (v *l100Env) consoleCells() []string {
	var out []string
	for _, o := range v.cells {
		for _, st := range o.Steps {
			if strings.Contains(st.Label, "break-glass on the console") && st.Answered && (strings.HasPrefix(st.Said, "session:") || strings.HasPrefix(st.Said, "refused:")) {
				out = append(out, o.ID)
				break
			}
		}
	}
	return out
}

// l100Records are port49's records since off in the words L98 uses, with where each came from and how the router had
// authenticated the session: `[rem_addr console, method local]`. The first is what shows a record came from the console.
func (v *l100Env) l100Records(off int64) []string {
	var out []string
	for _, r := range v.recs(off) {
		w := r.Words
		if v.fromConsole(r.RemAddr) {
			if v.shownConsole == nil {
				v.shownConsole = map[string]bool{}
			}
			v.shownConsole[r.TS.Format(time.RFC3339Nano)+" "+w] = true
		}
		var d []string
		if v.fam == "nxos" {
			d = append(d, "rem_addr "+strconv.Quote(r.RemAddr), "port "+strconv.Quote(r.Port))
		} else if r.RemAddr != "" {
			d = append(d, "rem_addr "+r.RemAddr)
		}
		if r.Method != "" {
			d = append(d, "method "+r.Method)
		}
		if len(d) > 0 {
			w += " [" + strings.Join(d, ", ") + "]"
		}
		out = append(out, w)
	}
	return out
}

// l100ConRec is a port49 record whose session came from the console.
type l100ConRec struct {
	TS                          string
	Event, Verdict, Reason, Key string
	RemAddr, Port, User         string
}

// fromConsole says whether a record's rem_addr is a console's. XR names it `console`. What NX-OS sends for its serial console is
// not known, so there every record of the router that did not come from the harness's own SSH address counts, whatever it holds
// (an empty value too), and the note shows the rem_addr and port that were seen.
func (v *l100Env) fromConsole(remAddr string) bool {
	if v.fam == "nxos" {
		host, _, _ := strings.Cut(tacacsAddr, ":")
		// `vsh_cli_<address>` is NX-OS's name for a configuration change over SSH.
		return remAddr != host && remAddr != "vsh_cli_"+host
	}
	return remAddr == "console"
}

// consoleRecs reads every record since off that names the router and came from the console, from the decision log itself:
// the decisions apart from the accounting records, and the accounting records apart.
func (v *l100Env) consoleRecs(off int64) (decisions, accounting, switchOwn []l100ConRec) {
	for _, m := range v.l.recordsSince(off) {
		sess, _ := m["session"].(map[string]any)
		dev, _ := m["device"].(map[string]any)
		if sess == nil || dev == nil || dev["name"] != v.node {
			continue
		}
		rem, _ := sess["rem_addr"].(string)
		port, _ := sess["port"].(string)
		user, _ := sess["username"].(string)
		if !v.fromConsole(rem) {
			continue
		}
		ts, _ := m["ts"].(string)
		ev, _ := m["event"].(string)
		verdict, _ := m["verdict"].(string)
		reason, _ := m["reason"].(string)
		rec := l100ConRec{User: user, TS: ts, Event: ev, Verdict: verdict, Reason: reason, RemAddr: rem, Port: port}
		if ev == "account" {
			if v.fam == "nxos" && rem == "" && user == "" {
				// No user and no address: where it came from is not shown (it follows a refused login).
				switchOwn = append(switchOwn, rec)
				continue
			}
			accounting = append(accounting, rec)
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			rec.Key = t.Format(time.RFC3339Nano) + " " + ev + " " + verdict + " " + reason
		}
		decisions = append(decisions, rec)
	}
	return decisions, accounting, switchOwn
}

// consoleRecordFacts compares every console record the cell caused with the ones its steps show. A record in no step is said
// so, with its time: a console session that no step of the harness explains. Accounting records are counted apart.
func (v *l100Env) consoleRecordFacts(o *l100Obs) {
	decisions, accounting, _ := v.consoleRecs(o.off)
	var extra []string
	for _, r := range decisions {
		if !v.shownConsole[r.Key] {
			extra = append(extra, fmt.Sprintf("%s %s %s %s", r.TS, r.Event, r.Verdict, r.Reason))
		}
	}
	if len(extra) > 0 {
		o.Facts = append(o.Facts, fmt.Sprintf("UNEXPLAINED: port49 recorded %d decision(s) from the console that no step of this cell shows (%d recorded in all): %s", len(extra), len(decisions), strings.Join(extra, "; ")))
	}
	if len(accounting) > 0 {
		o.Facts = append(o.Facts, v.accountingFact(accounting))
	}
}

// accountingFact says what port49 saw in accounting records. XR marks the console's records with the address "console", so it may
// say so. On NX-OS the address is the SSH client's or empty, and the test does not show where a record came from: it says only
// who the user was and what the address was.
func (v *l100Env) accountingFact(acc []l100ConRec) string {
	if v.fam != "nxos" {
		return fmt.Sprintf("port49 recorded %d accounting record(s) from the console in this cell; they are not counted as decisions", len(acc))
	}
	who := map[string]int{}
	for _, r := range acc {
		u, a := "user "+r.User, "address "+r.RemAddr
		if r.User == "" {
			u = "no user"
		}
		if r.RemAddr == "" {
			a = "no address"
		}
		who[u+" and "+a]++
	}
	var parts []string
	for k, n := range who {
		parts = append(parts, fmt.Sprintf("%s x%d", k, n))
	}
	sort.Strings(parts)
	return fmt.Sprintf("port49 recorded %d accounting record(s) that are not from the test's own SSH sessions (%s); the test does not show where they came from; they are not counted as decisions", len(acc), strings.Join(parts, "; "))
}
