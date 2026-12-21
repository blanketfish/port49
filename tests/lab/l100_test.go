//go:build lab

package lab

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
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
	l.guardClosed(t, l100Entry)
	pw, err := l73NewRootPassword()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := l88PasswordHash(p.name, pw)
	if err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	e := &l88Env{t: t, l: l, pw: pw, hash: hash}
	e.n = newL88Note(p, l100Transport(), pw, hash)
	e.n.id, e.noteName = l100Entry, l100Notes[p.sel]
	return newL100(e)
}

// l100Start is what the L100 lab test does first: the lab lock, the stop file and the free disk, no topology up, and the one
// image the selection names.
func l100Start(t *testing.T, test string) *l100Env { return l100StartOn(t, test, false) }

// l100StartOn is l100Start; with tls, it is the one L100 test that runs the shipped TLS file (PORT49_L88_TLS=1, set here), and the
// run's notes say it.
func l100StartOn(t *testing.T, test string, tls bool) *l100Env {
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
	if tls {
		t.Setenv("PORT49_L88_TLS", "1")
	} else if os.Getenv("PORT49_L88_TLS") != "" {
		t.Fatal("INVALID: L100 is plain TCP (unset PORT49_L88_TLS)")
	}
	return l100Prepare(t, chosen[0])
}

// TestL100 is the cells of L100 for one image: the first paste of the shipped file onto a router with no AAA, about 1.5 to 2
// hours on XRd and 2 to 3 hours on an N9Kv. Run by the lab owner: make lab-l100 PLATFORM=xrd261|nxos106|nxos.
func TestL100(t *testing.T) {
	v := l100Start(t, "TestL100")
	if v.fam == "xr" && os.Getenv("PORT49_L100_LINES") != "" {
		t.Fatal("INVALID: PORT49_L100_LINES (LINES=1) adds cell L on NX-OS; on XRd the console lines are make lab-l100-console-lines")
	}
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

// TestL100ConsoleTLS is the shipped XR TLS file (RFC 9887, port 300) on one router, deployed once and enrolled once (L73's
// enrolment, applied as L88 does), then cell B's checks: SSH and the console with port49d answering, answering ERROR and stopped.
// With PORT49_L100_LINES=1 the console lines of TestL100ConsoleLines are pasted too. About 20 minutes. Run by the lab owner:
// make lab-l100-console-tls [LINES=1].
func TestL100ConsoleTLS(t *testing.T) {
	v := l100StartOn(t, "TestL100ConsoleTLS", true)
	if v.fam != "xr" {
		t.Fatal("INVALID: TestL100ConsoleTLS is XRd's (PORT49_LAB_PLATFORMS=xrd261)")
	}
	lines := os.Getenv("PORT49_L100_LINES") == "1"
	v.noteName = "L100-cisco_xrd-tls-console.md"
	if lines {
		v.noteName = "L100-cisco_xrd-tls-console-lines.md"
	}
	l := v.l
	labsMu.Lock()
	labs[l.p.name] = l
	active = l
	labsMu.Unlock()
	l.once.Do(func() {})
	defer v.closePaste()
	suffix := map[bool]string{true: "-tls-console-lines", false: "-tls-console"}[lines]
	stopCap := l.capture(t, "L100-"+l.p.sel+suffix)
	v.n.capture(l.evidencePath)
	defer stopCap()
	v.afterFresh = v.enrolForTLS
	if lines {
		v.cellConsoleLines()
		v.finishConsoleTLS("with the console lines of TestL100ConsoleLines pasted after the file")
	} else {
		v.cellB()
		v.finishConsoleTLS("with the shipped file alone")
	}
	v.finish()
}

// enrolForTLS runs after the router is deployed: the router is enrolled (L73's PKI and the trust of its root, as L88 does), then
// port49d is started again on this run's config, which now holds the RFC 9887 listener and the inventory with the router's TLS entry.
func (v *l100Env) enrolForTLS() bool {
	if err := v.setDomainName(); err != nil {
		v.halt("domain_name_not_set", err)
		return false
	}
	if v.enrol != nil { // a test of the order plays the enrolment
		v.enrol()
	} else {
		v.enrolTLS()
	}
	// L88's sentences about its own cells do not belong in this note; the enrolment sentence stays.
	v.n.facts = l100DropL88Facts(v.n.facts)
	// port49d's server key was made by the enrolment: it is a run secret like the others, and the final secret check must not run
	// without knowing it, so a key that cannot be read stops the test before anything is pasted.
	if err := v.registerServerKey(); err != nil {
		v.t.Fatalf("INVALID: %v", err)
	}
	v.n.fact("The router already had its trustpoints and its certificate (L73's enrolment) before the shipped file was committed; the file's own `crypto ca trustpoint` lines were committed over them, and they are not compared when the running config is read back (XR may print them differently). The `aaa` and `tacacs-server` lines are.")
	if err := v.writeConfig(); err != nil {
		v.halt("config_not_written", err)
		return false
	}
	if err := v.writeInventory(true); err != nil {
		v.halt("inventory_not_written", err)
		return false
	}
	if err := v.l.stopDaemon(); err != nil {
		v.halt("port49d_not_controllable", err)
		return false
	}
	if err := v.l.startDaemonWith(v.cfgPath, true); err != nil {
		v.halt("port49d_not_started", err)
		return false
	}
	v.x.cur = "base"
	return true
}

// finishConsoleTLS is the note's closing facts for TestL100ConsoleTLS.
func (v *l100Env) finishConsoleTLS(what string) {
	v.noteCells()
	defer v.checkNoSecrets()
	v.n.fact("This note is the XRd console over RFC 9887 (TestL100ConsoleTLS), " + what + ". The router was deployed and enrolled once (L73's enrolment) and the shipped TLS file was committed over it; there is one cell. The first-paste cells, the plain TCP file and an NX-OS switch are in the other L100 notes; a hardware router's console and a second port49d are not covered.")
}

// l100DropL88Facts leaves out the two sentences L88's enrolment writes about its own cells.
func l100DropL88Facts(facts []string) []string {
	var keep []string
	for _, f := range facts {
		if strings.HasPrefix(f, "cells run over RFC 9887: a, b") || strings.HasPrefix(f, "port49d's server certificate carries both server addresses") {
			continue
		}
		keep = append(keep, f)
	}
	return keep
}

// registerServerKey reads port49d's server key from L73's private directory and registers it as a run secret.
func (v *l100Env) registerServerKey() error {
	dir, err := labPrivateSub("l73-" + v.l.p.name)
	if err != nil {
		return fmt.Errorf("the enrolment's private directory: %v", err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "server.key"))
	if err != nil || len(strings.TrimSpace(string(key))) == 0 {
		return fmt.Errorf("port49d's server key could not be read (%s), so the note's secret check cannot cover it", filepath.Base(dir))
	}
	v.secret(string(key))
	return nil
}

// l100DomainName is what the lab sets before the enrolment: XR will not enrol a certificate without a domain name ("Failed to enroll:
// ... Domain name is not configured", L73's run of 2026-10-21), and L100's startup config, which carries no AAA, carries none either.
const l100DomainName = "lab.port49.test"

// setDomainName sets it by break-glass and reads it back. It is the lab's, not the shipped file's, and the note says so.
func (v *l100Env) setDomainName() error {
	c, err := v.open()
	if err != nil {
		return fmt.Errorf("no break-glass session to set the domain name in: %v", v.x.say(err.Error()))
	}
	defer c.Close()
	o := &l100Obs{}
	if !v.config(c) {
		return fmt.Errorf("no configuration mode to set the domain name in")
	}
	v.say(c, o, "domain name", "domain name "+l100DomainName, 30*time.Second)
	st := v.say(c, o, "commit", "commit", 60*time.Second)
	v.xrEnd(c, o)
	if v.stepVerdict(st) != "accepted" {
		return fmt.Errorf("the commit of the domain name was %s", v.stepVerdict(st))
	}
	raw, ok := v.readRaw(c)
	if !ok || !strings.Contains(raw, "domain name "+l100DomainName) {
		return fmt.Errorf("the running config does not show `domain name %s` after the commit", l100DomainName)
	}
	v.n.fact("Before the enrolment the lab set `domain name " + l100DomainName + "` by break-glass: XR will not enrol a certificate without one, and L100's startup config has none. It is not part of the file under test. The two startup configs (`xrd-startup.cfg`, which L73 enrols on, and `l100-xrd-startup.cfg`) otherwise differ only in the TACACS+ and AAA lines, which L100's leaves out on purpose.")
	return nil
}
