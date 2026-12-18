//go:build lab

package lab

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/deviceaaa"
)

// L98: the first paste. A router with no AAA is given the shipped file, one line at a time, over SSH as break-glass, with
// port49d running. The cells and their grading are l98_cells.go's; this file is the lab part. The design is
// .superpowers/sdd/l98-design.md. One image per run: make lab-l98 PLATFORM=iosxe|iosxe1718|eos.

var l98Notes = map[string]string{
	"eos":       "L98-arista_eos.md",
	"iosxe":     "L98-cisco_iosxe.md",
	"iosxe1718": "L98-cisco_iosxe-iosxe1718.md",
}

func l98CaptureName(sel string) string {
	if optInPlatforms[sel] {
		return "L98-" + sel
	}
	return "L98"
}

const (
	l98LineWait = 90 * time.Second // one pasted line's answer
	l98FirstRec = 5 * time.Minute  // how long A1 waits for port49 to record a decision for the router
	l98OneWrite = 5 * time.Minute  // cell F's single write
	l98Settle   = 500 * time.Millisecond
)

func TestL98(t *testing.T) {
	if err := labOccupyForRun(labLockPath, "TestL98 pid "+strconv.Itoa(os.Getpid())); err != nil {
		t.Fatal(err)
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
	for _, p := range sel {
		if _, ok := l98Notes[p.sel]; ok {
			chosen = append(chosen, p)
		}
	}
	if len(chosen) != 1 {
		t.Fatalf("INVALID: L98 runs one image at a time; the selection names %d of eos, iosxe, iosxe1718 (PORT49_LAB_PLATFORMS=<one of them>)", len(chosen))
	}
	if os.Getenv("PORT49_L88_TLS") != "" {
		t.Fatal("INVALID: L98 is plain TCP (unset PORT49_L88_TLS)")
	}
	p := chosen[0]
	p.topo = "topologies/l98-" + p.sel + ".clab.yml"
	l := &lab{p: p, noTACACSGate: true}
	l.guardClosed(t, "L98")
	// Registered like labFor does, so TestMain's teardown stops the daemon and destroys the topology; the cells deploy
	// themselves, one fresh device each.
	labsMu.Lock()
	labs[p.name] = l
	active = l
	labsMu.Unlock()
	l.once.Do(func() {})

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
	e.n.id, e.noteName = "L98", l98Notes[p.sel]
	v := newL98Env(e)
	defer v.closePaste()
	stopCap := l.capture(t, l98CaptureName(p.sel))
	e.n.capture(l.evidencePath)
	defer stopCap()
	v.run()
	e.finish()
}

// ---------------------------------------------------------------------------------------------------------------------

type l98Env struct {
	*l88Env
	x    *l96Env
	sel  string
	xe   bool
	node string

	lines   []string // the shipped file's lines, rendered from deploy/device-aaa, never copied
	dLines  []string // the same lines in order D
	backOut []string // IOS XE: the file's back-out; EOS: the file's own `off` order
	eosOn   []string
	eosOff  []string

	invPath, cfgPath string
	inv              string // "in" or "out": what the inventory file says now
	pasteC           *cliConn
	cells            []l98Obs
	halted           string
	refusedFrom      int // B: the first refused line, 1-based, 0 when none
}

func newL98Env(e *l88Env) *l98Env {
	v := &l98Env{l88Env: e, sel: e.l.p.sel, node: e.l.p.node}
	v.xe = strings.HasPrefix(v.sel, "iosxe")
	ref := l88Refs[e.l.p.name]
	var err error
	v.lines, err = deviceaaa.Render(ref, "tcp", l88Values(e.l.p, l88Servers), labKeyDefault)
	if err != nil {
		e.t.Fatalf("INVALID: rendering the shipped file: %v", err)
	}
	if v.dLines, err = l98OrderDFor(v.lines); err != nil {
		e.t.Fatalf("INVALID: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "deploy", "device-aaa", ref+".cfg"))
	if err != nil {
		e.t.Fatal(err)
	}
	if v.xe {
		v.backOut, err = l98BackOutLines(string(raw))
	} else {
		v.eosOn, v.eosOff, err = l98EOSBackOut(string(raw))
	}
	if err != nil {
		e.t.Fatalf("INVALID: reading the back-out from the shipped file: %v", err)
	}
	dir, err := labPrivateSub("l98")
	if err == nil {
		err = os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		e.t.Fatal(err)
	}
	v.invPath, v.cfgPath = filepath.Join(dir, "inventory.yaml"), filepath.Join(dir, "port49d-l98.yaml")
	if err := v.writeConfig(); err != nil {
		e.t.Fatalf("INVALID: %v", err)
	}
	e.l.cfgOverride = v.cfgPath
	v.x = newL96Env(e)
	sha, _ := exec.Command("git", "-C", root, "log", "-1", "--format=%h", "--", "deploy/device-aaa").Output()
	e.n.fact("The file pasted is deploy/device-aaa/" + ref + ".cfg rendered by tests/deviceaaa (the harness carries no copy), last changed in commit " + strings.TrimSpace(string(sha)) +
		"; the two server addresses are 172.100.100.1 and 172.100.100.2, and port49d listens on 0.0.0.0:49 so both reach it (the second address is added to the bridge by the harness). The router starts with no AAA at all (tests/lab/configs/l98-*-startup.cfg), is deployed fresh for each of the cells C, B, A, D and F, and the config is never saved.")
	e.n.fact("`inventory.max_removed_percent` is raised to 100 in this run's port49d config: port49d refuses a reload that removes more than 10% of the devices and the lab has seven, so A2 and B1 would otherwise be refused. An operator who takes one router out of a small inventory meets the same bound; `port49 inventory diff` shows it.")
	e.n.fact(fmt.Sprintf("The file has %d lines. Order D is the alternative order: %s.", len(v.lines), "servers and group; console block; enable line; login and exec lists; accounting; `commands 1` and `7`; `config-commands`; `commands 15` (EOS: `commands all`) last"))
	return v
}

// writeConfig is the standing port49d config for this run: the lab's own, listening on every address, reading a private
// inventory and allowing a reload to remove every device.
func (v *l98Env) writeConfig() error {
	base, err := v.l.derivedConfig("", platformSessionAttributes[v.l.p.name], "")
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(base)
	if err != nil {
		return err
	}
	out := string(raw)
	for _, r := range [][2]string{
		{`listen: "172.100.100.1:49"`, `listen: "0.0.0.0:49"`},
		{"inventory_file: tests/lab/inventory-lab.yaml", "inventory_file: " + v.invPath},
	} {
		if !strings.Contains(out, r[0]) {
			return fmt.Errorf("tests/lab/port49d-lab.yaml has no line %q to replace", r[0])
		}
		out = strings.Replace(out, r[0], r[1], 1)
	}
	if strings.Contains(out, "\ninventory:") {
		return fmt.Errorf("tests/lab/port49d-lab.yaml already has an inventory: block")
	}
	out += "\ninventory:\n  max_removed_percent: 100\n"
	return os.WriteFile(v.cfgPath, []byte(out), 0o600)
}

// writeInventory writes the private inventory file: the lab's own, with the router's line left out when it is out.
func (v *l98Env) writeInventory(in bool) error {
	raw, err := os.ReadFile(filepath.Join(root, "tests", "lab", "inventory-lab.yaml"))
	if err != nil {
		return err
	}
	var keep []string
	found := false
	for _, ln := range strings.Split(string(raw), "\n") {
		if strings.Contains(ln, "name: "+v.node+",") {
			found = true
			if !in {
				continue
			}
		}
		keep = append(keep, ln)
	}
	if !found {
		return fmt.Errorf("tests/lab/inventory-lab.yaml has no device named %s", v.node)
	}
	if err := os.WriteFile(v.invPath, []byte(strings.Join(keep, "\n")), 0o600); err != nil {
		return err
	}
	v.inv = map[bool]string{true: "in", false: "out"}[in]
	return nil
}

// setInventory changes the inventory under a running port49d and reloads it. It returns port49d's own reload line.
func (v *l98Env) setInventory(in bool) (string, error) {
	var off int64
	if fi, err := os.Stat(v.l.errPath); err == nil {
		off = fi.Size()
	}
	if err := v.writeInventory(in); err != nil {
		return "", err
	}
	if v.l.daemon == nil || v.l.daemon.Process == nil {
		return "", fmt.Errorf("no port49d this run started to reload")
	}
	if err := syscall.Kill(v.l.daemon.Process.Pid, syscall.SIGHUP); err != nil {
		return "", err
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if buf, err := os.ReadFile(v.l.errPath); err == nil && int64(len(buf)) > off {
			for _, ln := range strings.Split(string(buf[off:]), "\n") {
				if strings.Contains(ln, "inventory reload") || strings.Contains(ln, "reloaded together") || strings.Contains(ln, "reload (") && strings.Contains(ln, "refused") {
					if strings.Contains(ln, "refused") {
						return ln, fmt.Errorf("port49d refused the inventory change: %s", ln)
					}
					return ln, nil
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return "", fmt.Errorf("no inventory reload line within 30 s of the SIGHUP")
}

// ---------------------------------------------------------------------------------------------------------------------
// A fresh router
// ---------------------------------------------------------------------------------------------------------------------

func (v *l98Env) halt(why string, err error) {
	if v.halted == "" {
		v.halted = why
		v.n.fact("the run stopped: " + why + ": " + v.x.say(fmt.Sprint(err)) + ". Every later cell is NOT MEASURED with this reason.")
	}
}

// fresh deploys a new router and starts port49d with the router in the inventory or out of it.
func (v *l98Env) fresh(in bool) bool {
	if v.halted != "" {
		return false
	}
	v.closePaste()
	v.l.down()
	v.l.resetForRedeploy()
	if err := v.writeInventory(in); err != nil {
		v.halt("inventory_not_written", err)
		return false
	}
	v.l.cfgOverride = v.cfgPath
	v.l.deploy()
	if v.l.err != nil {
		v.halt("deploy_failed", v.l.err)
		return false
	}
	v.addSecondAddress()
	return true
}

func (v *l98Env) closePaste() {
	if v.pasteC != nil {
		v.pasteC.Close()
		v.pasteC = nil
	}
}

// open opens break-glass over SSH and waits for the exec prompt.
func (v *l98Env) open() (*cliConn, error) {
	var c *cliConn
	var err error
	for try := 0; try < 3; try++ {
		if c, err = v.l.sshCLI(breakglassUser, breakglassPassword); err == nil {
			break
		}
		time.Sleep(10 * time.Second)
	}
	if err != nil {
		return nil, err
	}
	c.prompt = v.node + "#"
	if _, err := c.expect(60*time.Second, v.node+"#", v.node+">"); err != nil {
		c.Close()
		return nil, err
	}
	_, _ = c.sendExpect("terminal length 0", 30*time.Second, v.node+"#")
	return c, nil
}

// waitPrompt waits for the device to answer the line typed after from: the echo, its words, and a prompt. said is the
// words between, masked.
func (v *l98Env) waitPrompt(c *cliConn, from int, within time.Duration) (said string, ok bool) {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		seg := c.transcript()[from:]
		parts := strings.Split(strings.ReplaceAll(seg, "\r", ""), "\n")
		if len(parts) >= 2 {
			last := strings.TrimSpace(parts[len(parts)-1])
			if strings.HasPrefix(last, v.node) && (strings.HasSuffix(last, "#") || strings.HasSuffix(last, ">")) {
				return v.n.mask(strings.TrimSpace(strings.Join(parts[1:len(parts)-1], "\n"))), true
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return "", false
}

// config puts a session in configuration mode.
func (v *l98Env) config(c *cliConn) bool {
	cmd := "configure"
	if v.xe {
		cmd = "configure terminal"
	}
	from := len(c.transcript())
	if c.send(cmd) != nil {
		return false
	}
	_, ok := v.waitPrompt(c, from, 60*time.Second)
	return ok
}

// records are port49's decisions since off, as "event verdict reason".
func (v *l98Env) records(off int64) []string {
	var out []string
	for _, r := range v.l.recordsSince(off) {
		switch str(r, "event") {
		case "redeem", "escalate", "authorize_command", "authorize_session":
			out = append(out, str(r, "event")+" "+str(r, "verdict")+" "+str(r, "reason"))
		}
	}
	return out
}

// paste types lines one at a time and records, for each, the device's words, the time it took and port49's records.
func (v *l98Env) paste(c *cliConn, lines []string, o *l98Obs) {
	for i, ln := range lines {
		off := v.l.mark()
		from := len(c.transcript())
		t0 := time.Now()
		l := l98Line{N: i + 1, Text: v.n.mask(ln)}
		if err := c.send(ln); err != nil {
			l.Verdict = "no_answer"
			o.Lines = append(o.Lines, l)
			return
		}
		said, ok := v.waitPrompt(c, from, l98LineWait)
		l.Took, l.Said = time.Since(t0), said
		if !ok {
			l.Verdict = "no_answer"
			o.Lines = append(o.Lines, l)
			return
		}
		l.Verdict = l98Classify(said)
		if o.Port49d == "running" {
			time.Sleep(l98Settle)
			l.Records = v.records(off)
		}
		o.Lines = append(o.Lines, l)
	}
}

// readBack reads the running config. The pasting session is tried first; a router whose command authorization now
// refuses break-glass is read with port49d stopped, and the cell says so.
func (v *l98Env) readBack(c *cliConn, o *l98Obs, lines []string, gone bool) {
	read := func(c *cliConn) (string, bool) {
		_, _ = c.sendExpect("end", 30*time.Second, v.node+"#")
		from := len(c.transcript())
		if c.send("show running-config") != nil {
			return "", false
		}
		said, ok := v.waitPrompt(c, from, 120*time.Second)
		return said, ok && strings.Contains(said, "hostname ")
	}
	raw, ok := "", false
	if c != nil {
		raw, ok = read(c)
	}
	o.ReadBackHow = ""
	if !ok {
		err := v.x.admin(func(a *cliConn) error {
			raw, ok = read(a)
			return nil
		})
		if err != nil {
			v.halt("admin_path_lost", err)
		}
		o.ReadBackHow = "port49d stopped"
	}
	if !ok {
		o.ReadBack = "unknown"
		return
	}
	var bad []int
	if gone {
		bad = l98Gone(raw, lines)
	} else {
		bad = l98NotShown(raw, lines)
	}
	if len(bad) > 0 {
		o.ReadBack, o.NotShown = "missing", bad
		return
	}
	o.ReadBack = "all"
}

// emptyStart proves a fresh router has no AAA.
func (v *l98Env) emptyStart(c *cliConn) bool {
	from := len(c.transcript())
	if c.send("show running-config") != nil {
		return false
	}
	said, ok := v.waitPrompt(c, from, 120*time.Second)
	good, why := l98EmptyConfig(said)
	if !ok || !good {
		v.n.fact("the router did not start empty (" + why + "), so the cell is NOT MEASURED")
		return false
	}
	return true
}

func (v *l98Env) base(id string) l98Obs {
	return l98Obs{ID: id, Platform: v.sel, Inventory: v.inv, Port49d: "running", Want: len(v.lines)}
}

func (v *l98Env) add(o l98Obs) {
	if v.halted != "" && o.Missing == "" {
		o.Missing = v.halted
	}
	v.cells = append(v.cells, o)
	v.logf("cell %s: %d lines, %d refused, read back %s, missing %q, state ok %v", o.ID, len(o.Lines), len(o.refused()), o.ReadBack, o.Missing, o.StateOK)
}

// skip is a cell that could not run.
func (v *l98Env) skip(id, why string) {
	o := v.base(id)
	o.Missing = why
	v.add(o)
}

// pasteCell is the common cell: a fresh router, a paste of lines, a read-back, the proofs. keep leaves the pasting
// session open for the follow-up cell.
func (v *l98Env) pasteCell(id string, in bool, running bool, lines []string, keep bool) {
	if !v.fresh(in) {
		v.skip(id, v.halted)
		return
	}
	o := v.base(id)
	o.Want = len(lines)
	o.Inventory = v.inv
	if !running {
		if err := v.l.stopDaemon(); err != nil {
			v.halt("port49d_not_controllable", err)
			v.skip(id, v.halted)
			return
		}
		o.Port49d = "stopped"
	}
	off := v.l.mark()
	c, err := v.open()
	if err != nil {
		v.halt("no_break_glass_session", err)
		v.skip(id, v.halted)
		return
	}
	start := time.Now()
	if !v.emptyStart(c) {
		c.Close()
		o.Missing = "router_not_empty_at_start"
		v.add(o)
		return
	}
	if !v.config(c) {
		c.Close()
		o.Missing = "no_configuration_mode"
		v.add(o)
		return
	}
	v.paste(c, lines, &o)
	v.finishPaste(c, &o, off, start, keep)
}

// finishPaste reads back, proves the state and files the cell.
func (v *l98Env) finishPaste(c *cliConn, o *l98Obs, off int64, start time.Time, keep bool) {
	if len(o.noAnswer()) == 0 {
		v.readBack(c, o, v.lines, false)
	}
	all := v.records(off)
	switch {
	case o.Port49d == "stopped":
		o.StateOK = !l96Accepts()
	default:
		o.StateOK, _ = l98InventoryProved(o.Inventory, all)
		if !o.StateOK && o.Inventory == "in" && v.l.daemon != nil {
			// A router that never reached port49 proves nothing; the follow-up login below asks it once.
			if cc, err := v.open(); err == nil {
				cc.Close()
				time.Sleep(l98Settle)
				o.StateOK, _ = l98InventoryProved(o.Inventory, v.records(off))
			}
		}
	}
	if keep && c != nil {
		v.pasteC = c
	} else if c != nil {
		c.Close()
	}
	v.n.fact(fmt.Sprintf("cell %s took %s.", o.ID, time.Since(start).Round(time.Second)))
	v.add(*o)
}

// ---------------------------------------------------------------------------------------------------------------------
// The cells
// ---------------------------------------------------------------------------------------------------------------------

func (v *l98Env) run() {
	for _, id := range l98Cells(v.sel) {
		v.t.Logf("lab: cell %s", id)
		switch id {
		case "C":
			v.pasteCell("C", true, false, v.lines, false)
			if c := v.cell("C"); c == nil || gradeL98Cell(*c, l98Run{Platform: v.sel}).Outcome != "PASS" {
				// The control did not pass: every other cell is NOT MEASURED, so none is deployed.
				v.halt("control_did_not_pass", fmt.Errorf("cell C did not pass"))
			}
		case "B":
			v.pasteCell("B", true, true, v.lines, true)
			if o := v.cell("B"); o != nil {
				for _, l := range o.Lines {
					if l.Verdict == "refused" {
						v.refusedFrom = l.N
						break
					}
				}
			}
		case "B1":
			v.cellB1()
		case "A":
			v.pasteCell("A", false, true, v.lines, true)
		case "A1":
			v.cellA1()
		case "A2":
			v.cellA2()
		case "D":
			v.pasteCell("D", true, true, v.dLines, false)
		case "F":
			v.cellF()
		}
	}
	v.finish98()
}

func (v *l98Env) cell(id string) *l98Obs {
	for i := range v.cells {
		if v.cells[i].ID == id {
			return &v.cells[i]
		}
	}
	return nil
}

// cellB1: the same router, out of the inventory now; the locked-out operator logs in and finishes the paste.
func (v *l98Env) cellB1() {
	b := v.cell("B")
	if b == nil || v.halted != "" {
		v.skip("B1", "b_did_not_run")
		return
	}
	if v.refusedFrom == 0 {
		v.skip("B1", "b_had_no_refused_line")
		return
	}
	v.closePaste()
	o := v.base("B1")
	rest := v.lines[v.refusedFrom-1:]
	o.Want = len(rest)
	line, err := v.setInventory(false)
	if err != nil {
		v.halt("inventory_not_changed", err)
		v.skip("B1", v.halted)
		return
	}
	v.n.fact("B1, port49d's reload line: " + oneLine(v.n.mask(line)))
	o.Inventory = v.inv
	off := v.l.mark()
	start := time.Now()
	c, err := v.open()
	if err != nil {
		o.Missing = "no_break_glass_session_after_the_lockout"
		o.Lines = nil
		v.add(o)
		return
	}
	if !v.config(c) {
		c.Close()
		o.Missing = "no_configuration_mode"
		v.add(o)
		return
	}
	v.paste(c, rest, &o)
	v.finishPaste(c, &o, off, start, false)
}

// cellA1: the router joins the inventory after the paste. The pasting session is asked for a command, a port49 user logs
// in over SSH, and on IOS XE break-glass logs in on the console.
func (v *l98Env) cellA1() {
	a := v.cell("A")
	o := v.base("A1")
	if a == nil || v.halted != "" || v.pasteC == nil {
		v.skip("A1", "a_did_not_leave_a_session")
		return
	}
	line, err := v.setInventory(true)
	if err != nil {
		v.halt("inventory_not_changed", err)
		v.skip("A1", v.halted)
		return
	}
	v.n.fact("A1, port49d's reload line: " + oneLine(v.n.mask(line)))
	o.Inventory = v.inv
	off := v.l.mark()
	reloadAt := time.Now()

	// The pasting session, asked for a command now.
	from := len(v.pasteC.transcript())
	o.PasteSession = "unknown"
	if v.pasteC.send("show clock") == nil {
		said, ok := v.waitPrompt(v.pasteC, from, 60*time.Second)
		switch {
		case ok && l98Classify(said) == "refused":
			o.PasteSession = "refused"
		case ok:
			o.PasteSession = "worked"
		default:
			o.PasteSession = "closed"
		}
	}
	for _, r := range v.l.recordsSince(off) {
		if str(r, "event") == "authorize_command" && o.PasteUser == "" {
			o.PasteUser = l88RecUser(r)
		}
	}
	v.closePaste()

	// A port49 user over SSH, retried for the window in which the router answers by itself after it failed to reach port49.
	user := "alice01"
	o.PortUser = "unknown"
	deadline := time.Now().Add(l98FirstRec)
	for {
		tok, err := v.l.loginToken(user)
		if err != nil {
			v.halt("no_seed_token", err)
			break
		}
		c, arrival, kind, err := v.x.sshOpen(user, tok)
		if err == nil && arrival != "" {
			o.PortUser = "in"
			c.Close()
			break
		}
		if kind == "refused" {
			o.PortUser = "refused"
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Second)
	}
	if recs := v.records(off); len(recs) > 0 {
		o.FirstRecordIn = time.Since(reloadAt)
		o.StateOK, _ = l98InventoryProved("in", recs)
	}
	if v.xe {
		o.Console = "unknown"
		con, arrival, session, missing := v.x.consoleLogin(breakglassUser, breakglassPassword, nil)
		switch {
		case missing != "":
		case !session:
			o.Console = "refused"
		default:
			var lo l96Obs
			lo.Level, lo.Config = -1, "not_tried"
			v.x.look(con, &lo)
			switch {
			case lo.Config == "entered":
				o.Console = "config"
			case lo.Missing == "":
				o.Console = "level1"
			}
			_ = arrival
			v.x.logout(con)
		}
	}
	v.n.fact(fmt.Sprintf("A1: the first port49 record for the router came %s after the reload (0 means none within %s); the pasting session was then %s; port49 saw the pasting session as user %q.",
		o.FirstRecordIn.Round(time.Second), l98FirstRec, o.PasteSession, o.PasteUser))
	v.add(o)
}

// cellA2: the router leaves the inventory again and the back-out is pasted in a new break-glass session.
func (v *l98Env) cellA2() {
	if v.halted != "" || v.cell("A1") == nil {
		v.skip("A2", "a1_did_not_run")
		return
	}
	o := v.base("A2")
	line, err := v.setInventory(false)
	if err != nil {
		v.halt("inventory_not_changed", err)
		v.skip("A2", v.halted)
		return
	}
	v.n.fact("A2, port49d's reload line: " + oneLine(v.n.mask(line)))
	o.Inventory = v.inv
	back := v.backOut
	if !v.xe {
		// The enable password is set first: the two console lines on a switch with none open the console.
		v.x.setSecret()
		if v.x.halt != "" {
			v.halt("enable_password_not_set", fmt.Errorf("%s", v.x.halt))
			v.skip("A2", v.halted)
			return
		}
		back = slices.Concat(v.eosOn, v.eosOff)
	}
	o.Want = len(back)
	off := v.l.mark()
	start := time.Now()
	c, err := v.open()
	if err != nil {
		o.Missing = "no_break_glass_session"
		v.add(o)
		return
	}
	if !v.config(c) {
		c.Close()
		o.Missing = "no_configuration_mode"
		v.add(o)
		return
	}
	v.paste(c, back, &o)
	// What reads back as gone: the `no` lines' targets; the EOS `on` lines are turned off by the `off` lines after them.
	check := back
	if !v.xe {
		check = v.eosOff
	}
	if len(o.noAnswer()) == 0 {
		v.readBack(c, &o, check, true)
	}
	o.StateOK, _ = l98InventoryProved("out", v.records(off))
	c.Close()
	v.n.fact(fmt.Sprintf("cell A2 took %s.", time.Since(start).Round(time.Second)))
	v.add(o)
}

// cellF (IOS XE 17.13 only): cell A again, with the file sent in one write.
func (v *l98Env) cellF() {
	if !v.fresh(false) {
		v.skip("F", v.halted)
		return
	}
	o := v.base("F")
	o.Want = 1
	off := v.l.mark()
	start := time.Now()
	c, err := v.open()
	if err != nil {
		v.halt("no_break_glass_session", err)
		v.skip("F", v.halted)
		return
	}
	if !v.emptyStart(c) || !v.config(c) {
		c.Close()
		o.Missing = "router_not_ready"
		v.add(o)
		return
	}
	from := len(c.transcript())
	t0 := time.Now()
	if _, err := fmt.Fprint(c.in, strings.Join(v.lines, "\n")+"\nend\n"); err != nil {
		o.Missing = "write_failed"
		v.add(o)
		return
	}
	// Done when the transcript ends at the exec prompt and has stopped growing.
	deadline, last, still := time.Now().Add(l98OneWrite), -1, 0
	for time.Now().Before(deadline) && still < 30 {
		seg := c.transcript()[from:]
		if len(seg) == last && strings.HasSuffix(strings.TrimSpace(seg), v.node+"#") {
			still++
		} else {
			still = 0
		}
		last = len(seg)
		time.Sleep(100 * time.Millisecond)
	}
	l := l98Line{N: 1, Text: fmt.Sprintf("the whole file, %d lines, in one write", len(v.lines)), Took: time.Since(t0)}
	if still < 30 {
		l.Verdict = "no_answer"
	} else {
		l.Said = v.n.mask(c.transcript()[from:])
		l.Verdict = l98Classify(l.Said)
		l.Said = ""
		if l.Verdict == "refused" {
			l.Said = "a line of the write was refused; the device's words are in the transcript lines of the note"
		}
	}
	o.Lines = []l98Line{l}
	o.Want = 1
	v.finishPaste(c, &o, off, start, false)
}

// ---------------------------------------------------------------------------------------------------------------------
// The note
// ---------------------------------------------------------------------------------------------------------------------

func (v *l98Env) finish98() {
	run := l98Run{Platform: v.sel, Cells: v.cells}
	g := gradeL98(run)
	for i, o := range v.cells {
		c := g.Cells[i]
		v.n.cell(o.ID, c.Outcome, l98Sentence(o, c), l98LineTable(o))
	}
	if a := l98Answer(run, g); a != "" {
		v.n.fact("Answer: " + a)
	}
	v.n.fact("Not covered: TLS, a hardware console, a login by line password, a port49 host that is silent instead of resetting the connection.")
	v.n.cell("L98", g.Verdict, orWhy(g.Why), "")
	if g.Verdict == l96NotMeasured {
		v.t.Errorf("L98 is NOT MEASURED on %s: %s", v.sel, g.Why)
	}
	if g.Verdict == "FAIL" {
		v.t.Errorf("L98 FAIL on %s: %s", v.sel, g.Why)
	}
}
