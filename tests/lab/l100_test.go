//go:build lab

package lab

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// l100Note is the results note of each image L100 runs on.
var l100Notes = map[string]string{
	"xrd261":  "L100-cisco_xrd.md",
	"nxos106": "L100-cisco_nxos-nxos106.md",
	"nxos":    "L100-cisco_nxos.md",
}

// l100Prepare is l98Prepare for L100: the entry's own topology and note, and the router starting with no AAA at all.
func l100Prepare(t *testing.T, chosen platform) *l100Env {
	t.Helper()
	if err := l98GlobalInit(); err != nil {
		t.Fatalf("INVALID: the lab set-up: %v", err)
	}
	p := chosen
	p.topo = "topologies/l100-" + p.sel + ".clab.yml"
	l := &lab{p: p, noTACACSGate: true}
	l.guardClosed(t, "L100")
	pw, err := l73NewRootPassword()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := l88PasswordHash(p.name, pw)
	if err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	e := &l88Env{t: t, l: l, pw: pw, hash: hash}
	e.n = newL88Note(p, "tcp", pw, hash)
	e.n.id, e.noteName = "L100", l100Notes[p.sel]
	return newL100(e)
}

// l100Start is what the L100 lab test does first: the lab lock, the stop file and the free disk, no topology up, and the one
// image the selection names.
func l100Start(t *testing.T, test string) *l100Env {
	t.Helper()
	if err := labOccupyForRun(labLockPath, test+" pid "+strconv.Itoa(os.Getpid())); err != nil {
		t.Fatal(err)
	}
	if err := labGuardAt(l66StopSentinel, "/", l66DiskFloorMB); err != nil {
		t.Fatalf("%v", err)
	}
	if out, err := exec.Command("docker", "ps", "--filter", "label=containerlab", "--format", "{{.Names}}").Output(); err != nil {
		t.Fatalf("INVALID: docker ps: %v", err)
	} else if s := strings.TrimSpace(string(out)); s != "" {
		t.Fatalf("a containerlab topology is already up (%s): the lab is single-occupant", strings.ReplaceAll(s, "\n", ", "))
	}
	sel, _, err := platformSelection()
	if err != nil {
		t.Fatal(err)
	}
	var chosen []platform
	for _, p := range append(rowsFor(sel, false), rowsFor(sel, true)...) {
		if _, ok := l100Notes[p.sel]; ok {
			chosen = append(chosen, p)
		}
	}
	if len(chosen) != 1 {
		t.Fatalf("INVALID: %s runs one image at a time; the selection names %d of the images it can run (PORT49_LAB_PLATFORMS=xrd261, nxos106 or nxos)", test, len(chosen))
	}
	if os.Getenv("PORT49_L88_TLS") != "" {
		t.Fatal("INVALID: L100 is plain TCP (unset PORT49_L88_TLS)")
	}
	return l100Prepare(t, chosen[0])
}

// TestL100 is the cells of L100 for one image: the first paste of the shipped file onto a router with no AAA, about 1.5 to 2
// hours on XRd and 2 to 3 hours on an N9Kv. Run by the lab owner: make lab-l100 PLATFORM=xrd261|nxos106|nxos.
func TestL100(t *testing.T) {
	v := l100Start(t, "TestL100")
	tag, err := l100CellsTag(v.fam, os.Getenv("PORT49_L100_CELLS"))
	if err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	if tag != "" {
		// A partial run has names of its own for the note, the capture, the evidence and the kept records, so that it never
		// replaces what a full run's note points to.
		v.noteName = strings.TrimSuffix(v.noteName, ".md") + tag + ".md"
		v.keepTag = tag
	}
	l := v.l
	labsMu.Lock()
	labs[l.p.name] = l
	active = l
	labsMu.Unlock()
	l.once.Do(func() {})
	defer v.closePaste()
	stopCap := l.capture(t, "L100-"+l.p.sel+tag)
	v.n.capture(l.evidencePath)
	defer stopCap()
	v.run()
	v.finish()
}

// TestL100Console is XRd's console, alone (cells S and B of TestL100, with their other steps): break-glass on it with no AAA, then with
// the router in the inventory after the shipped file is committed, and with port49d stopped (about 15 minutes). Run by the lab owner: make lab-l100-console.
func TestL100Console(t *testing.T) {
	v := l100Start(t, "TestL100Console")
	if v.fam != "xr" {
		t.Fatal("INVALID: TestL100Console is XRd's console (PORT49_LAB_PLATFORMS=xrd261); an N9Kv's console is cell S of TestL100")
	}
	v.noteName = "L100-cisco_xrd-console.md"
	l := v.l
	labsMu.Lock()
	labs[l.p.name] = l
	active = l
	labsMu.Unlock()
	l.once.Do(func() {})
	defer v.closePaste()
	stopCap := l.capture(t, "L100-"+l.p.sel+"-console")
	v.n.capture(l.evidencePath)
	defer stopCap()
	v.cellS() // the console of a router with no AAA
	v.cellB() // and after the commit: port49d answering, then stopped, then the undo on the console
	v.finishConsole()
	v.finish()
}

// TestL100ConsoleLines is the short console test with a list of its own for the console (about 5 minutes). Run by the lab owner:
// make lab-l100-console-lines.
func TestL100ConsoleLines(t *testing.T) {
	v := l100Start(t, "TestL100ConsoleLines")
	if v.fam != "xr" {
		t.Fatal("INVALID: TestL100ConsoleLines is XRd's console (PORT49_LAB_PLATFORMS=xrd261)")
	}
	v.noteName = "L100-cisco_xrd-console-lines.md"
	l := v.l
	labsMu.Lock()
	labs[l.p.name] = l
	active = l
	labsMu.Unlock()
	l.once.Do(func() {})
	defer v.closePaste()
	stopCap := l.capture(t, "L100-"+l.p.sel+"-console-lines")
	v.n.capture(l.evidencePath)
	defer stopCap()
	v.cellConsoleLines()
	v.finishConsoleLines()
	v.finish()
}
