//go:build lab

package lab

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// l98XBEndWait is how long the end check waits after port49d is back, before it logs in: a router that still asks port49 answers by
// itself, with no record, for 30 to 39 s after port49d returns (L88). A test of the harness shortens it.
var l98XBEndWait = 60 * time.Second

// cellXB (IOS XE): the whole back-out, as its own observed row. A fresh router takes the whole file in the new order. The back-out
// (l98IOSXEBackOut) is then typed block by block. The first block is typed the way an operator has to: with the router out of the
// inventory (port49 would refuse the break-glass session's configuration lines once the file is in), after the wait A2 makes, in
// a new break-glass session. The router goes back into the inventory for the checks, which are the stop pass's: after every
// block break-glass logs in again over SSH and on the console in each state port49d can be in. A line the router refuses is
// recorded, and the paste goes on; the config is always read back. Nothing here is part of L98.
func (v *l98Env) cellXB() {
	if !v.xe {
		return
	}
	lines, stops, err := l98IOSXEBackOut(v.lines)
	if err != nil {
		v.halt("back_out_not_derived", err)
		v.skip("XB", v.halted)
		return
	}
	v.xbStops = stops
	v.xbMode = true
	defer func() { v.xbMode = false }()
	v.n.fact(fmt.Sprintf("Cell XB, the whole back-out for IOS XE, a proposal: before this test nobody had typed it on a router in this order. The router first takes the whole file in the new order. Then these %d lines are typed, in %d blocks, in the order that keeps a way in: command authorization first (the open session is then not asked about its commands), accounting, the enable line, the default exec and login lists changed to `local` (not removed, so there is never a moment without a list), the console block only after that (with `aaa new-model` on and no login list at all the console asks for nothing and is open at level 1), the group, the servers. `aaa new-model` stays: nobody has measured what `no aaa new-model` leaves. The first block is typed with the router out of the inventory, after the wait A2 makes, in a new break-glass session, because port49 refuses the break-glass session's configuration lines once the file is in; the published steps leave the router out until the last line, and putting it back is only for this cell's checks. A block whose lines port49 refuses with the router in the inventory is typed again the same way, and the row says so. After each block break-glass logs in again over SSH and on the console in the states port49d can be in; where it arrives at level 1, `enable` with the right secret is tried. A line the router refuses is recorded and the paste goes on. Lines that may want another form on a real router: `no privilege exec level 7 clear counters` and the long `no aaa accounting` lines. Every line: %s.", len(lines), len(stops), strings.Join(lines, " | ")))
	o := v.base("XB")
	o.Want = len(lines)
	if !v.fresh(true) {
		v.skip("XB", v.halted)
		return
	}
	c, err := v.open()
	if err != nil {
		v.halt("no_break_glass_session", err)
		v.skip("XB", v.halted)
		return
	}
	defer func() { c.Close() }()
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
	acct := v.base("acct")
	v.paste(c, []string{"username " + l98ProbeLvl1 + " privilege 1 secret 0 " + v.lvl1pw}, &acct)
	if len(acct.refused()) > 0 || len(acct.noAnswer()) > 0 {
		o.Missing = "level_1_account_not_added"
		v.add(o)
		return
	}
	// The file, in the new order, with no checks. The first line is `aaa new-model`: what the router shows after it alone
	// (`aaa session-id common`, say) is the baseline the end check leaves out.
	pre := v.base("XBfile")
	v.paste(c, v.dLines[:1], &pre)
	if raw, ok := v.configText(c); ok {
		o.XBBase = l98XBLines(raw)
	}
	if !v.config(c) {
		o.Missing = "no_configuration_mode_for_the_file"
		v.add(o)
		return
	}
	rest := v.base("XBfile")
	v.paste(c, v.dLines[1:], &rest)
	if len(pre.refused())+len(rest.refused()) > 0 || len(pre.noAnswer())+len(rest.noAnswer()) > 0 || len(pre.Lines)+len(rest.Lines) < len(v.dLines) {
		o.Missing = "the_file_was_not_pasted_before_the_back_out"
		v.add(o)
		return
	}
	segs := l98Segments(lines, stops)
	upReady := true
	for i, st := range stops {
		off := v.l.mark()
		start := len(o.Lines)
		inInventory := true
		if i == 0 {
			// The first block, out of the inventory, in a new break-glass session.
			nc, ok := v.xbTypeOut(&o, segs[i], st.Label)
			if !ok {
				v.add(o)
				return
			}
			c.Close()
			c = nc
			inInventory = false
		} else {
			if !v.config(c) {
				o.Missing = "no_configuration_mode_before_" + strings.ReplaceAll(strings.ToLower(st.Label), " ", "_")
				v.add(o)
				return
			}
			tmp := v.base("XB")
			v.paste(c, segs[i], &tmp)
			l98AppendLines(&o, tmp.Lines)
			if l98PortRefused(o.Lines[start:]) {
				// Port49 refused the session's lines with the router in the inventory: typed again, out of it.
				o.Lines = o.Lines[:start]
				nc, ok := v.xbTypeOut(&o, segs[i], st.Label)
				if !ok {
					v.add(o)
					return
				}
				c.Close()
				c = nc
				inInventory = false
			}
		}
		if len(o.noAnswer()) > 0 {
			o.Missing = "no_answer_at_" + strings.ReplaceAll(strings.ToLower(st.Label), " ", "_")
			v.add(o)
			return
		}
		// Nothing asks port49d once the default login list is `local`.
		early := i >= 4
		v.loginIn = !early
		if !inInventory {
			upReady = false // port49d was restarted: its first record is waited for before the "up" checks
		}
		upReady = v.stopStates(&o, c, st, l98XBStates(i), early, upReady, i+1 < len(stops) && !early)
		v.keepFile(fmt.Sprintf("cell-XB-stop-%d-records.jsonl", i+1), l98KeepRecords(v.l.recordsSince(off)))
		if v.halted != "" {
			o.Missing = v.halted
			v.add(o)
			return
		}
		if !v.config(c) {
			// A refused or unreadable configuration mode is not a stop: the next block is typed in a new session.
			nc, err := v.openDiagnosed("XB")
			if err != nil || !v.config(nc) {
				o.Missing = "no_configuration_mode_after_" + strings.ReplaceAll(strings.ToLower(st.Label), " ", "_")
				v.add(o)
				return
			}
			c.Close()
			c = nc
		}
	}
	v.xbEnd(&o, c)
	v.add(o)
}

// l98AppendLines adds a block's answers to the cell's, numbered on from the lines already there.
func l98AppendLines(o *l98Obs, lines []l98Line) {
	n := len(o.Lines)
	for _, l := range lines {
		l.N += n
		o.Lines = append(o.Lines, l)
	}
}

// l98PortRefused says whether any of the lines was refused with a record of port49 refusing the command (the router in the
// inventory, a break-glass session whose configuration lines port49 decides on).
func l98PortRefused(lines []l98Line) bool {
	for _, l := range lines {
		if l.Verdict != "refused" {
			continue
		}
		for _, r := range l.Records {
			if strings.HasPrefix(r, "authorize_command deny") {
				return true
			}
		}
	}
	return false
}

// xbTypeOut types a block with the router out of the inventory, as an operator has to: the inventory changes, the wait A2 makes,
// a new break-glass session, the block. The router is put back into the inventory afterwards, only for this cell's checks. It
// returns the pasting session.
func (v *l98Env) xbTypeOut(o *l98Obs, seg []string, label string) (*cliConn, bool) {
	lines, err := v.setInventory(false)
	v.n.fact("XB, " + label + ", the router taken out of the inventory: " + strings.Join(lines, " | "))
	if err != nil {
		o.Missing = "inventory_not_changed"
		return nil, false
	}
	time.Sleep(l98RouterOwnWait)
	v.n.fact(l98OwnWaitFact("XB, "+label, l98RouterOwnWait))
	c, err := v.openDiagnosed("XB")
	if err != nil {
		v.n.fact("XB, " + label + ": " + v.x.say(err.Error()))
		o.Missing = "no_break_glass_session_with_the_router_out"
		return nil, false
	}
	if !v.config(c) {
		c.Close()
		o.Missing = "no_configuration_mode_with_the_router_out"
		return nil, false
	}
	tmp := v.base("XB")
	v.paste(c, seg, &tmp)
	l98AppendLines(o, tmp.Lines)
	o.XBOut = append(o.XBOut, label)
	lines, err = v.setInventory(true)
	v.n.fact("XB, " + label + ", the router put back for the checks: " + strings.Join(lines, " | "))
	if err != nil {
		o.Missing = "inventory_not_changed_back"
		c.Close()
		return nil, false
	}
	return c, true
}

// xbEnd is what is looked at once the last block is in: the config read back, and then, with the router in the inventory and
// port49d up, 60 s after it came back, whether the router still asks port49. All four have to hold for the row to say it does
// not: the config names no server, group or list for port49; a port49 user with an unused token is refused over SSH (a router that
// still asked port49 would let it in); port49 recorded nothing for the router; the capture's headers show no connection attempt
// from it to port 49 in that minute.
func (v *l98Env) xbEnd(o *l98Obs, c *cliConn) {
	configClean, configRead := false, false
	if raw, ok := v.configText(c); ok {
		configRead = true
		o.XBRead = true
		o.XBLeft = l98XBLeft(raw, o.XBBase)
		configClean = !l98XBNamesPort49(raw)
	}
	if !v.x.enter("up") {
		o.XBEnd = "The end check was not made: port49d did not come back up."
		return
	}
	synBefore, errBefore := v.xbSYNCount()
	mark := v.l.mark()
	time.Sleep(l98XBEndWait)
	where := "at the end, port49d up"
	v.probeSSH(o, where+", break-glass over SSH", breakglassUser, breakglassPassword, nil)
	// A port49 user with a token never used: the router, asking port49, would let it in.
	userResult := "unknown"
	if user, ok := l98PortUserFor(v.portLogins); ok {
		v.portLogins++
		if tok, err := v.l.loginToken(user); err == nil {
			before := len(o.Steps)
			v.probeSSH(o, where+", a port49 user with an unused token over SSH", user, tok, nil)
			if len(o.Steps) > before {
				s := &o.Steps[before]
				s.Must = true // a session here is a FAIL: the router still asks port49
				userResult = s.Result
			}
		}
	}
	v.consoleChecks(o, c, where, "", "", nil)
	if v.held != nil && len(o.Steps) > 0 && o.Steps[len(o.Steps)-1].Result == "in" {
		ct := consoleTyper(v.held)
		o.Steps = append(o.Steps, v.probeEnable(ct, where+", console, `enable` with a wrong secret", v.x.wrong, true))
		o.Steps = append(o.Steps, v.probeEnable(ct, where+", console, `enable` with the right secret", breakglassPassword, false))
	}
	// The count and the records cover the 60 s wait and the logins after it: a router that asks port49 only when someone logs in
	// shows itself there.
	time.Sleep(l98Settle) // port49d's last records are on disk
	recs := v.records(mark)
	synAfter, errAfter := v.xbSYNCount()
	known := errBefore == nil && errAfter == nil
	o.XBEnd = l98XBNoLongerAsks(configRead, configClean, userResult, len(recs), synAfter-synBefore, known)
	o.XBStill, _ = l98XBEndFindings(configRead, configClean, userResult, len(recs), synAfter-synBefore, known)
	v.n.fact(fmt.Sprintf("Cell XB, at the end: port49 recorded %d decisions for the router in the %s wait and the logins after port49d was back: %s", len(recs), l98XBEndWait, strings.Join(recs, ", ")))
}

// xbSYNCount counts the router's connection attempts to port 49 in the capture so far, from its headers only.
func (v *l98Env) xbSYNCount() (int, error) {
	if v.xbSYNs != nil {
		return v.xbSYNs()
	}
	// The raw capture, written live by tcpdump (-U: every packet is on disk when it is read); flushed first. A count from a file
	// that did not grow after the probe, or from a capture with no earlier connection from the router at all (this cell always
	// makes some, with the file in and port49d up), would read as "no attempts" and is not a count.
	var grew bool
	if v.flushCap != nil {
		grew = v.flushCap()
	} else {
		grew = v.l.flushCapture(v.t)
	}
	if !grew {
		return 0, fmt.Errorf("the capture did not grow when probed, so its tail may be short")
	}
	n, _, err := pcapTACACSOpens(v.l.capAbs)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, fmt.Errorf("the capture holds no connection from the router to port 49 at all, so the count is not working")
	}
	return n, nil
}

// TestL98BackOut is cell XB alone, on IOS XE, with its own note, capture and kept folder (the stop pass does not run it). It takes
// the whole file in the new order, types the back-out block by block and checks the logins after each block.
func TestL98BackOut(t *testing.T) {
	v, e, l := l98Start(t, "TestL98BackOut", func(p platform) bool { return strings.HasPrefix(p.sel, "iosxe") })
	p := l.p
	e.n.test = "L98BackOut"
	e.n.id, e.noteName = l98Entry(p.sel)+"-backout", strings.Replace(l98NoteName(p.sel), l98Entry(p.sel)+"-", l98Entry(p.sel)+"-backout-", 1)
	labsMu.Lock()
	labs[p.name] = l
	active = l
	labsMu.Unlock()
	l.once.Do(func() {})
	defer v.closePaste()
	stopCap := l.capture(t, l98CaptureName(p.sel)+"-backout")
	e.n.capture(l.evidencePath)
	defer stopCap()
	v.keepTag = "-backout"
	v.runBackOut()
	e.finish()
}

// runBackOut is cell XB alone: the stop pass's start (the level-1 password, the enable tokens), the cell, and its row.
func (v *l98Env) runBackOut() {
	v.backOutBegin()
	v.cellXB()
	v.finishStops()
}

// backOutBegin is everything TestL98BackOut does before the cell's first deploy: the stop pass's start and the note's own facts.
func (v *l98Env) backOutBegin() {
	v.xbOnly = true
	v.stopsBegin()
	v.n.fact("This note measures one thing, cell XB: whether the reference AAA file can be taken off an IOS XE router again, line by line, and what each login can do after each block. It is a proposal, observed here, and not part of L98's result: no row of the register rests on it. The file is deploy/device-aaa/" + l88Refs[v.l.p.name] + ".cfg rendered by tests/deviceaaa; the router starts with no AAA (tests/lab/configs/l98-*-startup.cfg) and the config is never saved. The router is in the inventory except where the cell says otherwise. port49d listens on ALL interfaces of the lab machine in this test; it declines every source address that is not in its inventory, and the tokens are throwaway.")
}
