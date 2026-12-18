//go:build lab

package lab

import (
	"fmt"
	"strings"
)

// cellXB (IOS XE): the whole back-out, as its own observed row. A fresh router takes the whole file in the new order, then the
// back-out (l98IOSXEBackOut) is pasted block by block in the pasting session. After every block, break-glass logs in again
// over SSH and on the console, in each state port49d can be in (up, stopped and, while the default login list still asks it,
// answering ERROR): the stop pass's own checks, at eight stops of the back-out. At the end the router is in the inventory with
// port49d up and the config is read back. Nothing here is part of L98.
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
	v.n.fact(fmt.Sprintf("Cell XB, the whole back-out for IOS XE, a proposal: nobody has typed it on a router in this order. The router first takes the whole file in the new order. Then these %d lines are pasted, in %d blocks, in the order that keeps a way in: command authorization first (the open session is then not asked about its commands), accounting, the enable line, the default exec and login lists changed to `local` (not removed, so there is never a moment without a list), the console block only after that (with `aaa new-model` on and no login list at all the console asks for nothing and is open at level 1), the group, the servers. `aaa new-model` stays: nobody has measured what `no aaa new-model` leaves. After each block break-glass logs in again over SSH and on the console, in the states port49d can be in. Lines that may want another form on a real router: `no privilege exec level 7 clear counters` and the long `no aaa accounting` lines; every line's answer is kept: %s.", len(lines), len(stops), strings.Join(lines, " | ")))
	v.stopsCell("XB", lines, stops, l98XBStates)
	v.xbStops = stops
}

// xbEnd is what is looked at once the last block is in: the config read back for what the back-out left behind, and break-glass
// over SSH and on the console with the router in the inventory and port49d up. port49 should record nothing for these logins:
// the router no longer asks it.
func (v *l98Env) xbEnd(o *l98Obs, c *cliConn) {
	if raw, ok := v.configText(c); ok {
		o.XBRead = true
		o.XBLeft = l98XBLeft(raw)
	}
	where := "at the end, port49d up"
	mark := v.l.mark()
	v.probeSSH(o, where+", break-glass over SSH", breakglassUser, breakglassPassword, nil)
	v.consoleChecks(o, c, where, "", "", nil)
	// The console, logged in as break-glass: `enable` with a wrong secret is refused and with the right one reaches 15.
	if v.held != nil && len(o.Steps) > 0 && o.Steps[len(o.Steps)-1].Result == "in" {
		ct := consoleTyper(v.held)
		o.Steps = append(o.Steps, v.probeEnable(ct, where+", console, `enable` with a wrong secret", v.x.wrong, true))
		o.Steps = append(o.Steps, v.probeEnable(ct, where+", console, `enable` with the right secret", breakglassPassword, false))
	}
	recs := v.records(mark)
	v.n.fact(fmt.Sprintf("Cell XB, at the end: port49 recorded %d decisions for the router during those logins (none means the router no longer asks it): %s", len(recs), strings.Join(recs, ", ")))
}
