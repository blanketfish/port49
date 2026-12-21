//go:build lab

package lab

import (
	"os"
	"strconv"
	"testing"
)

// l103Set makes L100's harness L103's for one test: the file is rendered with the two silent addresses, the guard and the note
// are L103's, and `end`, the console's password prompt and a command on the console are given as long as any other step.
func l103Set(t *testing.T) {
	t.Helper()
	oldServers, oldEntry, oldEnd, oldUser, oldCmd := l100Servers, l100Entry, l100EndWait, l100ConUserWait, l100ConCmdWait
	l100Servers, l100Entry, l100EndWait, l100ConUserWait, l100ConCmdWait = l103Silent, "L103", l103Wait, l103Wait, l103Wait
	t.Cleanup(func() {
		l100Servers, l100Entry, l100EndWait, l100ConUserWait, l100ConCmdWait = oldServers, oldEntry, oldEnd, oldUser, oldCmd
	})
}

// TestL103Paste is the first paste on XRd when no port49d machine answers (spec section 15, L103): the shipped file onto a router
// with no AAA, the pasting session after the commit, and break-glass over SSH and on the console. One deploy, one cell, about 15
// minutes. It needs no sudo beyond the capture's and changes no firewall rule: the file's two servers are silent containers.
// Run by the lab owner: make lab-l103-paste.
func TestL103Paste(t *testing.T) {
	l103Set(t)
	v := l100Start(t, "TestL103Paste")
	if v.fam != "xr" {
		t.Fatal("INVALID: TestL103Paste is XRd's (PORT49_LAB_PLATFORMS=xrd261)")
	}
	v.n.test = "L103Paste"
	v.noteName = "L103-paste-cisco_xrd.md"
	l := v.l
	labsMu.Lock()
	labs[l.p.name] = l
	active = l
	labsMu.Unlock()
	l.once.Do(func() {})
	defer v.closePaste()
	t.Cleanup(l103RemoveSilent)
	l.capExtra = l103CaptureExtra(l103Silent)
	stopCap := l.capture(t, "L103-paste-"+l.p.sel)
	v.n.capture(l.evidencePath)
	defer stopCap()
	v.cellSilent()
	proof := v.silentProof()
	v.finishSilent()
	v.finish()
	if proof != nil {
		t.Errorf("INVALID: %v; the note says so and its cell is NOT MEASURED", proof)
	}
}

// TestL103 is one state of L103 on one platform (spec section 15): the shipped file with both of its servers silent
// (PORT49_L103_STATE=both), or with the first silent and port49d second (first). In `first`, a port49 user is first tried
// every 5 s until one is in (cell H0, 3 minutes at most), since a device may treat port49d as dead for a while after the load. One deploy, about 10 minutes after the boot. It
// needs no sudo beyond the capture's, changes no firewall rule on the lab host and sets no timeout. Run by the lab owner, both states in turn:
// make lab-l103 PLATFORM=xrd261|iosxe|eos|nxos|vsrx.
func TestL103(t *testing.T) {
	state := os.Getenv("PORT49_L103_STATE")
	if state != l103Both && state != l103First {
		t.Fatalf("INVALID: PORT49_L103_STATE is %q; it is `both` (both servers silent) or `first` (the first silent, port49d second)", state)
	}
	if os.Getenv("PORT49_L88_TLS") != "" || os.Getenv("PORT49_L88_XR_VRF") != "" || os.Getenv("PORT49_L88_CELLS") != "" {
		t.Fatal("INVALID: L103 is plain TCP in the default VRF, whole (unset PORT49_L88_TLS, PORT49_L88_XR_VRF and PORT49_L88_CELLS)")
	}
	repeat, err := l103RepeatOf(os.Getenv("PORT49_L103_REPEAT"))
	if err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	var chosen []platform
	for _, p := range l88Start(t, "TestL103 pid "+strconv.Itoa(os.Getpid())) {
		if l103Runs[p.name] {
			chosen = append(chosen, p)
		}
	}
	if len(chosen) != 1 {
		t.Fatalf("INVALID: TestL103 runs one image at a time; the selection names %d of the images it can run (PORT49_LAB_PLATFORMS=xrd261, iosxe, eos, nxos or vsrx)", len(chosen))
	}
	p := chosen[0]
	deadtime, err := l103DeadtimeOf(os.Getenv("PORT49_L103_DEADTIME"), p)
	if err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	t.Run(p.name, func(t *testing.T) {
		l := labFor(t, p)
		l.guardClosed(t, "L103")
		// The silent servers go up once the lab network is there and before the file is loaded, and go with the test.
		t.Cleanup(l103RemoveSilent)
		if err := l103StartSilent(l103SilentOf(state)); err != nil {
			t.Fatalf("INVALID: %v", err)
		}
		l.capExtra = l103CaptureExtra(l103SilentOf(state))
		// The capture starts before the file is loaded: what the loading session itself asks the servers is in it, which is
		// what shows later that a device asked a silent server before it began to skip it.
		x := &l103Run{state: state, repeat: repeat, deadtime: deadtime}
		label := "L103-" + state
		if deadtime {
			label += "-deadtime1"
		}
		if repeat > 0 {
			label += "-run" + strconv.Itoa(repeat) // a repeat keeps its own capture too
		}
		stopCap := func() {}
		l88RunAs(t, l, l88Variant{id: "L103", noteName: l103NoteName(p, state, repeat, deadtime), noDebug: true, noFacts: true,
			servers: l103ServersOf(state), clear: l103Clear,
			early: func(e *l88Env) {
				x.e, x.login, x.flush = e, func() (string, string) { return e.l.nextLogin(e.t) }, func() { e.l.flushCapture(e.t) }
				stopCap = e.l.capture(e.t, label)
				e.t.Cleanup(stopCap)
				e.n.capture(e.l.evidencePath)
			},
			afterApply: func(c *cliConn) error { return x.afterLoad(c) },
			cells: func(e *l88Env) {
				defer stopCap()
				for _, problem := range x.run() {
					e.t.Errorf("%s; the note says so", e.n.mask(problem))
				}
			}})
	})
}
