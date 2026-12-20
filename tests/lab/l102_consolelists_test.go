//go:build lab

package lab

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestL102ConsoleLists is cell T alone, on IOS XE: the file as it ships goes onto a router in the inventory, a port49 user turns
// the console's own lists on as the file says, break-glass uses the console, and the port49 user turns them off again as the
// file says. It has its own note and capture. Run it with: make lab-l102-console-lists PLATFORM=iosxe|iosxe1718.
func TestL102ConsoleLists(t *testing.T) {
	if os.Getenv(l98ConsoleListsEnv) == "on" {
		t.Fatalf("INVALID: this test starts from the file as it ships; run it without %s", l98ConsoleListsEnv)
	}
	v, e, l := l98Start(t, "TestL102ConsoleLists", func(p platform) bool { return strings.HasPrefix(p.sel, "iosxe") })
	p := l.p
	e.n.test = "L102ConsoleLists"
	e.n.id, e.noteName = "L102-console-lists", strings.Replace(l98NoteName(p.sel), "L102-", "L102-console-lists-", 1)
	labsMu.Lock()
	labs[p.name] = l
	active = l
	labsMu.Unlock()
	l.once.Do(func() {})
	defer v.closePaste()
	stopCap := l.capture(t, l98CaptureName(p.sel)+"-console-lists")
	e.n.capture(l.evidencePath)
	defer stopCap()
	v.runConsoleLists()
	e.finish()
}

// l102AcctWait is how long after the last command port49's records are read: a router may send its accounting late. A test of
// the harness shortens it.
var l102AcctWait = 10 * time.Second

// l102Records reads port49's records since mark. A test of the harness puts made-up records here, because the fake router
// sends no accounting.
var l102Records = func(v *l98Env, mark int64) []map[string]any { return v.l.recordsSince(mark) }

// runConsoleLists is the whole of cell T and its row.
func (v *l98Env) runConsoleLists() {
	v.n.facts = nil
	on, err := l98WithConsoleLists(v.dLines)
	var off []string
	if err == nil {
		var raw []byte
		if raw, err = os.ReadFile(filepath.Join(root, "deploy", "device-aaa", l88Refs[v.l.p.name]+".cfg")); err == nil {
			off, err = l98BackOutLines(string(raw))
		}
	}
	if err != nil {
		v.t.Fatalf("INVALID: %v", err)
	}
	v.n.fact("This note measures one thing, cell T: the console's own lists of the IOS XE file, turned on and off again on a router that keeps port49, as the file's comment says to do it. " +
		"The file as it ships (the twelve lines commented out) is pasted by break-glass over SSH onto a router that has no AAA and is in the inventory, with port49d running. " +
		"Then a port49 user over SSH pastes the whole file again with the twelve lines on; break-glass logs in on the console and types commands, and port49's records for it in that time are counted, the accounting records apart; " +
		"the port49 user types the file's lines that turn the lists off again; and break-glass tries the console with port49d up and stopped. " +
		"It is observed, and no row of the register closes on it alone.")
	v.n.fact("Expected before the run, none of it measured: the file as it ships refuses break-glass on the console while port49d is up; with the lines on the console takes break-glass at level 15 and refuses a wrong password (L98 saw that with the lines pasted together with the file); with them off again the console refuses break-glass while port49d is up and takes it at level 15 once port49d is stopped. Whether port49 gets accounting records from the console with the lines on is not known.")
	v.n.fact("Not covered: TLS, a hardware console, the lines on with port49d stopped or answering ERROR (L98 has those for the file pasted with the lines), and a paste of the lines that stops partway.")
	var r l102Lists
	v.pasteCell(l98PasteSpec{id: "T", in: true, running: true, lines: v.dLines, after: func(c *cliConn, o *l98Obs, _ int64) {
		r = v.consoleLists(o, on, off)
	}})
	o := v.cell("T")
	if o == nil {
		v.n.cell("T", l96NotMeasured, orWhy(v.halted), "")
		v.t.Errorf("T: not measured: %s", v.halted)
		return
	}
	if o.Missing != "" || len(o.refused()) > 0 || len(o.noAnswer()) > 0 {
		why := orDefault(o.Missing, "the_first_paste_did_not_go_in")
		v.n.cell("T", l96NotMeasured, why, l98LineTable(*o))
		v.t.Errorf("T: not measured: %s", why)
		return
	}
	how, unexpected := l102ListsRow(r)
	if len(unexpected) > 0 {
		how = "UNEXPECTED: " + strings.Join(unexpected, "; ") + ". " + how
		v.t.Errorf("T: %s", strings.Join(unexpected, "; "))
	}
	if r.OnConsole.Result == "in" && !r.Acct.Measured() {
		how = "The accounting count is NOT MEASURED; the rest is observed. " + how
		v.t.Errorf("T: the accounting count is not measured: no accounting record from the router in the window")
	}
	var table []string
	for _, s := range o.Steps {
		table = append(table, fmt.Sprintf("%s: %s", l98StepWords(s), s.Label))
	}
	v.n.cell("T", "OBSERVED", how, strings.Join(table, "\n"))
	v.n.facts = append([]string{"In short: " + how}, v.n.facts...)
}

// consoleLists runs after the shipped file went in, with the pasting session still open and never typed in again.
func (v *l98Env) consoleLists(o *l98Obs, on, off []string) l102Lists {
	var r l102Lists
	// A port49 user works, and the console refuses break-glass: the file as it ships.
	v.accessChecks(o)
	r.PortUser, r.Before = o.PortUser, o.Console

	// The port49 user who turns the lists on and off.
	user, ok := l98PortUserFor(v.portLogins)
	if !ok {
		r.OnFirst = "no port49 user was left"
		return r
	}
	v.portLogins++
	tok, err := v.l.loginToken(user)
	if err != nil {
		r.OnFirst = "no token could be read"
		return r
	}
	sc, _, kind, err := v.x.sshOpen(user, tok)
	if err != nil {
		r.OnFirst = "the port49 user's login: " + l98SSHResult(kind, "", false)
		return r
	}
	defer sc.Close()
	r.OnWho = "a port49 user over SSH"
	_, _ = sc.sendExpect("terminal length 0", 30*time.Second, v.node+"#")
	if !v.config(sc) {
		r.OnFirst = "the port49 user got no configuration mode"
		return r
	}
	po := v.base("T-on")
	v.paste(sc, on, &po)
	r.OnLines, r.OnRefused = len(po.Lines), len(po.refused())
	if ref := po.refused(); len(ref) > 0 {
		r.OnFirst = ref[0].Text
	}
	for _, l := range po.Lines {
		if strings.Contains(l.Said, "aaa authorization console' is useless") {
			r.Warnings++
		}
	}
	v.n.fact("T, turning the lists on, line by line: " + l98LineTable(po))
	r.OnShown = "unread"
	if raw, ok := v.configText(sc); ok {
		r.OnShown = "all"
		if bad := l98NotShown(raw, on); len(bad) > 0 {
			r.OnShown = "missing"
			v.n.fact(fmt.Sprintf("T, with the lists on, the running config lacks the file's lines %v.", bad))
		}
	}

	// The console with the lists on, port49d up: a wrong password, then break-glass, who types commands.
	label := "the lists on, port49d up, console, "
	r.OnWrong = l98Step{Label: label + "wrong password", Result: "unknown", Must: true}
	if v.resetConsole(label+"wrong password", sc) {
		r.OnWrong = v.consoleStep(label+"wrong password", breakglassUser, v.x.wrong)
		r.OnWrong.Must = true
	}
	o.Steps = append(o.Steps, r.OnWrong)
	r.OnConsole = l98Step{Label: label + "break-glass", Result: "unknown"}
	mark := v.l.mark()
	if v.resetConsole(label+"break-glass", sc) {
		r.OnConsole = v.consoleStep(label+"break-glass", breakglassUser, breakglassPassword)
	}
	o.Steps = append(o.Steps, r.OnConsole)
	if r.OnConsole.Result == "in" && v.held != nil {
		tc := consoleTyper(v.held)
		for _, cmd := range []string{"show privilege", "show users", "configure terminal", "end"} {
			if _, err := tc.sendExpect(cmd, 30*time.Second, v.node); err == nil {
				r.Typed++
			}
		}
		// The control: one `show` by the port49 user over SSH in the same window. Its accounting record shows that the
		// router's accounting reaches port49 and is counted here.
		_, _ = sc.sendExpect("show privilege", 30*time.Second, v.node+"#")
		time.Sleep(l102AcctWait)
		r.AcctWait = l102AcctWait
		r.Acct = l102CountAccounting(l102Records(v, mark), v.node, breakglassUser, user)
	}

	// Off again, by the same port49 user, with the file's own lines.
	if !v.config(sc) {
		r.OffFirst = "the port49 user got no configuration mode"
		return r
	}
	fo := v.base("T-off")
	v.paste(sc, off, &fo)
	r.OffLines, r.OffRefuse = len(fo.Lines), len(fo.refused())
	if ref := fo.refused(); len(ref) > 0 {
		r.OffFirst = ref[0].Text
	}
	v.n.fact("T, turning the lists off again, line by line: " + l98LineTable(fo))
	r.OffGone = "unread"
	if raw, ok := v.configText(sc); ok {
		r.OffGone = "all"
		left, missing := l98Gone(raw, off), l98NotShown(raw, v.dLines)
		if len(left) > 0 || len(missing) > 0 {
			r.OffGone = "left"
			v.n.fact(fmt.Sprintf("T, after turning the lists off: of the lines typed, %v are not as typed in the running config; of the shipped file's lines, %v are missing.", left, missing))
		}
	}

	// The console with the lists off again: port49d up, then stopped.
	label = "the lists off again, port49d up, console, break-glass"
	r.AfterUp = l98Step{Label: label, Result: "unknown"}
	if v.resetConsole(label, sc) {
		r.AfterUp = v.consoleStep(label, breakglassUser, breakglassPassword)
	}
	o.Steps = append(o.Steps, r.AfterUp)
	label = "the lists off again, port49d stopped, console, break-glass"
	r.AfterStop = l98Step{Label: label, Result: "unknown"}
	if v.x.enter("stopped") {
		if v.resetConsole(label, nil) {
			r.AfterStop = v.consoleStep(label, breakglassUser, breakglassPassword)
		}
		if !v.x.enter("up") {
			v.halt("port49d_not_restarted", fmt.Errorf("port49d did not come back up after the checks"))
		}
	}
	o.Steps = append(o.Steps, r.AfterStop)
	return r
}
