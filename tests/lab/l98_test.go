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

	"github.com/blanketfish/port49/tests/deviceaaa"
)

// L98: the first paste. A router with no AAA is given the shipped file, one line at a time, over SSH as break-glass, with
// port49d running. The cells and their grading are l98_cells.go's; this file is the lab part. The design is
// .superpowers/sdd/l98-design.md, the review is review-0a3b48e5.md. One image per run:
// make lab-l98 PLATFORM=iosxe|iosxe1718|eos.

var l98Notes = map[string]string{
	"eos":       "L98-arista_eos.md",
	"iosxe":     "L98-cisco_iosxe.md",
	"iosxe1718": "L98-cisco_iosxe-iosxe1718.md",
}

// l98NoteName is the run's note: L98's names, under the entry the run writes.
func l98NoteName(sel string) string {
	return strings.Replace(l98Notes[sel], "L98-", l98Entry(sel)+"-", 1)
}

func l98CaptureName(sel string) string {
	if optInPlatforms[sel] {
		return l98Entry(sel) + "-" + sel
	}
	return l98Entry(sel)
}

// The waits a test of the harness itself (the fake router) shortens; a real run never changes them.
var (
	l98Settle      = 500 * time.Millisecond
	l98ConfigWait  = 120 * time.Second // the running config read back
	l98WaitForAll  = 2 * time.Minute   // waitFor: how long port49's record of a state is waited for
	l98WaitForNext = 10 * time.Second  // waitFor: between two rounds
	l98ConsoleLook = 15 * time.Second  // the console step: how long the console is watched for a prompt before Enter is pressed
)

const (
	l98LineWait = 90 * time.Second // one pasted line's answer
	l98FirstRec = 5 * time.Minute  // how long A1 and D wait for port49 to answer the router (L88's 30 to 39 s window)
	l98OneWrite = 5 * time.Minute  // cell F's single write
)

// l98RouterOwnWait is waited after port49d is restarted in B1 and A2: a router that tried port49d during the gap
// answers by itself for 30 to 39 s (L88) and would leave those cells with no record to prove the inventory. A test of the
// harness shortens it; a real run never does.
var l98RouterOwnWait = 45 * time.Second

// l98GlobalInit is the once-per-run setup every platform needs (the repository root, the daemon config, the built binary and
// its capability). A deploy runs it, but L98 reads files under root before its first deploy, so it runs first here, through
// the same once. A test of the set-up replaces it with a version that touches no binary and no sudo.
var l98GlobalInit = func() error {
	globalOnce.Do(func() { globalErr = initGlobal() })
	return globalErr
}

// l98Prepare is everything TestL98 does between choosing the platform and its first deploy: the global set-up, the guard
// on a closed row, the run's password and note, the shipped file rendered from the repository, order D, the staged startup
// file and topology, and the port49d config. It deploys nothing and registers nothing.
func l98Prepare(t *testing.T, chosen platform) (*l98Env, *l88Env, *lab) {
	t.Helper()
	if err := l98GlobalInit(); err != nil {
		t.Fatalf("INVALID: the lab set-up: %v", err)
	}
	p := chosen
	p.topo = "topologies/l98-" + p.sel + ".clab.yml"
	l := &lab{p: p, noTACACSGate: true}
	l.guardClosed(t, l98Entry(p.sel))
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
	e.n.id, e.noteName = l98Entry(p.sel), l98NoteName(p.sel)
	return newL98Env(e), e, l
}

func TestL98(t *testing.T) {
	v, e, l := l98Start(t, "TestL98", nil)
	p := l.p
	// Registered like labFor does, so TestMain's teardown stops the daemon and destroys the topology; the cells deploy
	// themselves, one fresh device each.
	labsMu.Lock()
	labs[p.name] = l
	active = l
	labsMu.Unlock()
	l.once.Do(func() {})
	defer v.closePaste()
	stopCap := l.capture(t, l98CaptureName(p.sel))
	e.n.capture(l.evidencePath)
	defer stopCap()
	v.run()
	e.finish()
}

// l98Start is what every L98 lab test does first: the lab lock, the stop file and the free disk, a check that no topology
// is up, and the one image the selection names (among those l98Notes knows, and where only is not nil, those it accepts).
func l98Start(t *testing.T, test string, only func(platform) bool) (*l98Env, *l88Env, *lab) {
	t.Helper()
	if err := labOccupyForRun(labLockPath, test+" pid "+strconv.Itoa(os.Getpid())); err != nil {
		t.Fatal(err)
	}
	// The same start every other lab run makes (l88Start): the stop file and the free disk.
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
		if _, ok := l98Notes[p.sel]; ok && (only == nil || only(p)) {
			chosen = append(chosen, p)
		}
	}
	if len(chosen) != 1 {
		t.Fatalf("INVALID: %s runs one image at a time; the selection names %d of the images it can run (PORT49_LAB_PLATFORMS=<one of them>)", test, len(chosen))
	}
	if os.Getenv("PORT49_L88_TLS") != "" {
		t.Fatal("INVALID: L98 is plain TCP (unset PORT49_L88_TLS)")
	}
	return l98Prepare(t, chosen[0])
}

// TestL98DStopPoints is where D's seven stopping points will run on IOS XE: the console in three states, a wrong password,
// the level-1 account with a wrong `enable` secret, and a new SSH login at each stop. The stops are data
// (l98DStopPoints in l98_cells.go, with their own test); the cells that use them are built only if D wins L98.
func TestL98DStopPoints(t *testing.T) {
	t.Skip("D's seven stopping points are data in l98_cells.go; the cells that run them are built only if D passes L98")
}

// ---------------------------------------------------------------------------------------------------------------------

type l98Env struct {
	*l88Env
	x    *l96Env
	sel  string
	xe   bool
	node string
	addr string

	lines   []string // the shipped file's lines, rendered from deploy/device-aaa, never copied
	dLines  []string // the same lines in order D
	legacy  []string // the same lines in the order of commit f5c8f341: what cell B pastes, so that it still shows a lockout
	dRaw    []string // order D with the file's comments: what cell F sends in one write
	backOut []string // IOS XE with the console's own lists turned on: the file's lines that turn them off again
	conOff  bool     // IOS XE: the file as it ships, with the console's own lists off (l98ConsoleOff)
	eosOn   []string
	eosOff  []string

	invPath, cfgPath string
	inv              string      // "in" or "out": what the inventory file says now
	scaffoldNoted    bool        // the note's scaffolding fact is written once
	lvl1pw           string      // the probe's level-1 account's password, made for the run
	reloadAt         time.Time   // when port49d was listening again after the last change of inventory
	swaps            [][2]string // extra exact replacements for port49d's config (a test points the listeners at its own)
	pasteC           *cliConn
	held             *l96Console // a console held since before the cell's paste: logged in, then reset before each check
	resetOK          bool        // the held console was reset (and proved so) since the last change; the next check uses it
	cells            []l98Obs
	halted           string
	refusedB         bool         // B had a refused line
	portLogins       int          // port49 users used since the router was deployed; each login takes a new one
	exitShown        bool         // EOS: the console's words after the first `exit` are in the note
	arrivalShown     bool         // the note says where break-glass arrived over SSH, once
	guard            func() error // the lab's stop file and free-disk rule, taken before each cell
	deployRouter     func() bool  // nil in every real run; the fake router's test plays the deploy with it
	// The hooks L100 sets for XR and NX-OS: nil is L98's own behaviour on IOS XE and EOS (l100_dialect.go).
	promptOf    func(seg, node string) (said, prompt string, ok bool) // how a prompt of the node is read
	classify    func(said string) string                              // the grading of one line's answer
	keepGuard   func(name string, data []byte) ([]byte, error)        // L100: masks the run's secrets in a kept file, or refuses it
	arriveFn    func(c *cliConn) (*cliConn, error)                    // takes a new SSH session to where the cells use it
	enterConfig func(c *cliConn) bool                                 // puts a session in configuration mode
	answerAsked func(c *cliConn) string                               // a line the device answered with a question: how it is answered, and the words that say so
	loginIn     bool                                                  // the stop pass: the default login list is in, so port49 records a `redeem` for each login
	keepTag     string                                                // "" for a full run; "-a2-nosave-1" and the like for a partial one: in the name of the kept folder
	sshHostPort string                                                // "" is the router's own address and port 22; a test of the harness points it at its own server
	only        map[string]bool                                       // set: run only these cells
	noSave      bool                                                  // set: the save check is left out (the A2 comparison)

	// resetOKByCaller: the caller says the console stands at a login prompt that is to be used as it is (B1's diagnosis).
	resetOKByCaller bool

	xbStops  []l98Stop   // the stops of the IOS XE whole back-out (cell XB), for its row
	flushCap func() bool // a test of the harness: stands in for the capture's flush
	xbOnly   bool        // TestL98BackOut: cell XB alone, with its own note
	xbMode   bool        // cell XB is running: the console's `enable` is tried where it arrives at level 1
	// xbSYNs counts the router's connection attempts to port 49 so far (nil: from the capture's headers); a test of the harness
	// replaces it.
	xbSYNs func() (int, error)

	// openStaged is nil in every real run: a test that plays a router in memory answers the staged login with it.
	openStaged func(user, pw string) (*cliConn, string, error)

	eraseNoted map[string]bool // the save check's notes about the erase command, each once
}

func newL98Env(e *l88Env) *l98Env {
	v := &l98Env{l88Env: e, sel: e.l.p.sel, node: e.l.p.node, addr: e.l.p.addr,
		guard: func() error { return labGuardAt(l66StopSentinel, "/", l66DiskFloorMB) }}
	v.xe = strings.HasPrefix(v.sel, "iosxe")
	ref := l88Refs[e.l.p.name]
	var err error
	v.lines, err = deviceaaa.Render(ref, "tcp", l88Values(e.l.p, l88Servers), labKeyDefault)
	if err != nil {
		e.t.Fatalf("INVALID: rendering the shipped file: %v", err)
	}
	v.conOff = l98ConsoleOff(v.sel)
	switch {
	case v.conOff && l98HasConsoleLists(v.lines):
		e.t.Fatalf("INVALID: the shipped IOS XE file has the console's own lists on; this run would write %s, which is for the file with them off", l98Entry(v.sel))
	case v.xe && !v.conOff:
		// The lists turned on, as an operator who removes the `! ` has them: the file L98 measured.
		if v.lines, err = l98WithConsoleLists(v.lines); err != nil {
			e.t.Fatalf("INVALID: %v", err)
		}
	}
	if v.dLines, err = l98OrderDFor(v.lines); err != nil {
		e.t.Fatalf("INVALID: %v", err)
	}
	if v.legacy, err = l98OrderLegacyFor(v.lines); err != nil {
		e.t.Fatalf("INVALID: %v", err)
	}
	withComments, err := deviceaaa.RenderKeepingComments(ref, "tcp", l88Values(e.l.p, l88Servers), labKeyDefault)
	if err != nil {
		e.t.Fatalf("INVALID: rendering the shipped file with its comments: %v", err)
	}
	if v.xe && !v.conOff {
		if withComments, err = l98WithConsoleLists(withComments); err != nil {
			e.t.Fatalf("INVALID: %v", err)
		}
	}
	if v.dRaw, err = l98OrderDWithComments(withComments); err != nil {
		e.t.Fatalf("INVALID: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "deploy", "device-aaa", ref+".cfg"))
	if err != nil {
		e.t.Fatal(err)
	}
	switch {
	case v.conOff:
		// The file as it ships has nothing to turn off again, and cell A2 is not needed.
	case v.xe:
		v.backOut, err = l98BackOutLines(string(raw))
	default:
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
	if !v.xe {
		// The switch's enable-password hash is made now, under a random salt, into a private copy of the startup file and of
		// the topology (0600, in this run's own directory). The committed file holds a placeholder; the hash is never logged.
		committed, rerr := os.ReadFile(filepath.Join(root, "tests", "lab", "configs", "l98-eos-startup.cfg"))
		topo, terr := os.ReadFile(e.l.topoPath())
		if rerr != nil || terr != nil {
			e.t.Fatalf("INVALID: reading the EOS startup file or topology: %v %v", rerr, terr)
		}
		staged, serr := l98StageEOSStartup(committed, breakglassPassword)
		if serr != nil {
			e.t.Fatalf("INVALID: %v", serr)
		}
		startup := filepath.Join(dir, "leaf1-startup.cfg")
		stagedTopo, terr := l98StageTopology(topo, startup)
		if terr != nil {
			e.t.Fatalf("INVALID: %v", terr)
		}
		topoPath := filepath.Join(dir, "l98-eos.clab.yml")
		// The hash is a run secret before the first deploy: the session transcript carries the whole config, and the note and
		// the evidence step both check for it.
		if h := l98StagedHash(staged); h != "" {
			addRunSecret(h)
			e.n.addSecret(h)
		} else {
			e.t.Fatal("INVALID: the staged startup file has no hash line")
		}
		// Removed by teardown, after the lab is destroyed (the destroy reads the staged topology), also when the run fails or
		// is interrupted.
		e.l.stagedFiles = append(e.l.stagedFiles, startup, topoPath)
		if err := os.WriteFile(startup, staged, 0o600); err != nil {
			e.t.Fatal(err)
		}
		if err := os.WriteFile(topoPath, stagedTopo, 0o600); err != nil {
			e.t.Fatal(err)
		}
		e.l.topoOverride = topoPath
	}
	v.invPath, v.cfgPath = filepath.Join(dir, "inventory.yaml"), filepath.Join(dir, "port49d-l98.yaml")
	if err := v.writeConfig(); err != nil {
		e.t.Fatalf("INVALID: %v", err)
	}
	e.l.cfgOverride = v.cfgPath
	v.x = newL96Env(e)
	v.x.curID = l98Entry(v.sel) // the device's words lines are written "<curID>: the device's words (...)": never an empty start
	sha := l98FileCommit(root, ref)
	e.n.fact("The file pasted is deploy/device-aaa/" + ref + ".cfg rendered by tests/deviceaaa (the harness carries no copy), last changed in commit " + sha +
		"; the two server addresses are 172.100.100.1 and 172.100.100.2, and port49d listens on 0.0.0.0:49 so both reach it (the second address is added to the bridge by the harness). In this test port49d listens on ALL interfaces of the lab machine; it declines every source address that is not in its inventory, the inventory holds only the lab's own devices, and the tokens are throwaway. The router starts with no AAA at all (tests/lab/configs/l98-*-startup.cfg), is deployed fresh for each of the cells " + l98FreshCells(v.sel) + ", and the config is saved only by the save check at the end of " + l98RunCells(v.sel, "D", "F", "A1") + " (who can `write memory`), which erases the startup config again before a try that would not be credited otherwise; the router is destroyed afterwards and never reloaded.")
	e.n.fact("Changing the inventory under a running port49d: no reload of a running port49d is measured here. The harness writes the inventory file, stops port49d cleanly and starts it again on the same config, and waits until it listens and its own log names the number of devices the file holds. The time port49d was away is in the note, and the time it was listening again is where A1's wait for the first record starts.")
	e.n.fact(l98OrderFact(v))
	if v.conOff {
		e.n.fact("This run pastes the IOS XE file as it ships: the console's own lists (twelve lines) are commented out, so the console follows the default lists, and `aaa authorization console` makes the router ask them for the level and the commands there too. With port49d answering, break-glass is expected to be refused on the console, as over SSH; the console is checked for that after the paste (A1, D, F), and nobody saves from it. Cell A2 is not needed: the file has nothing to turn off again. The file with the lists turned on is what L98 measured (PORT49_L98_CONSOLE_LISTS=on runs it again).")
	} else if v.xe {
		e.n.fact("This run pastes the IOS XE file with the console's own lists turned on (PORT49_L98_CONSOLE_LISTS=on): the twelve commented-out lines with the `! ` removed, as an operator who turns them on has them. Cell A2 types the file's lines that turn them off again.")
	}
	if v.xe {
		e.n.fact("Before the paste the console line has `login local` and `exec-timeout 0 0` (from the startup file), so it asks for a local user. A console with no login line at all, as on a router nobody has configured, is not measured, and G speaks only for the first kind.")
	}
	return v
}

// writeConfig is the standing port49d config for this run: the lab's own, listening on every address and reading a private
// inventory. The staging of the lab's private files is done here, so the daemon reads this very file. swaps are further
// exact replacements: a test of the restart points the listeners and the files at its own.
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
	for _, r := range append([][2]string{
		{`listen: "172.100.100.1:49"`, `listen: "0.0.0.0:49"`},
		{"inventory_file: tests/lab/inventory-lab.yaml", "inventory_file: " + v.invPath},
	}, v.swaps...) {
		if !strings.Contains(out, r[0]) {
			return fmt.Errorf("tests/lab/port49d-lab.yaml has no line %q to replace", r[0])
		}
		out = strings.Replace(out, r[0], r[1], 1)
	}
	out += l88TLSSplit.Block // the TLS runs: the RFC 9887 listener stays across restarts; empty in every other run
	if out, err = stagePrivateFiles(out); err != nil {
		return err
	}
	return os.WriteFile(v.cfgPath, []byte(out), 0o600)
}

// writeInventory writes the private inventory file: the lab's own, with the router's line left out when it is out.
func (v *l98Env) writeInventory(in bool) error {
	raw, err := os.ReadFile(filepath.Join(root, "tests", "lab", "inventory-lab.yaml"))
	if err != nil {
		return err
	}
	if l88TLSSplit.Inventory != "" { // the TLS runs: the inventory with the router's TLS entry
		raw = []byte(l88TLSSplit.Inventory)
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

// restartDaemon stops port49d cleanly and starts it again on the same config, waits until it listens (the harness's own
// health check), and returns how long it was away and the lines of its log that name the devices it admitted.
func (v *l98Env) restartDaemon() (away time.Duration, admitted []string, err error) {
	var off int64
	if fi, e := os.Stat(v.l.errPath); e == nil {
		off = fi.Size()
	}
	stopped := time.Now()
	if err := v.l.stopDaemon(); err != nil {
		return 0, nil, err
	}
	base, err := v.l.configPath()
	if err == nil {
		err = v.l.startDaemonWith(base, true)
	}
	if err != nil {
		return time.Since(stopped), nil, err
	}
	// Listening again: this is the moment A1's wait for the first record counts from.
	v.reloadAt = time.Now()
	away = v.reloadAt.Sub(stopped)
	// port49d opens its listener before it prints the "devices admitted" line, so the line may come a moment after the
	// health check passes: look for it for up to 5 s.
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		admitted = nil
		if buf, e := os.ReadFile(v.l.errPath); e == nil && int64(len(buf)) > off {
			for _, ln := range strings.Split(string(buf[off:]), "\n") {
				if strings.Contains(ln, "devices admitted") {
					admitted = append(admitted, v.n.mask(strings.TrimSpace(ln)))
				}
			}
		}
		if len(admitted) > 0 || time.Now().After(end) {
			break
		}
	}
	return away, admitted, nil
}

// setInventory changes the inventory under port49d by restarting it; no reload is measured. The inventory file is written, port49d is stopped cleanly and started on the
// same config, and the change counts only when its own log says it admitted as many devices as the file holds. The lines
// returned are what the note records, including how long port49d was away.
func (v *l98Env) setInventory(in bool) ([]string, error) {
	if err := v.writeInventory(in); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(v.invPath)
	if err != nil {
		return nil, err
	}
	want := l98InventoryDevices(string(raw))
	away, admitted, err := v.restartDaemon()
	lines := []string{fmt.Sprintf("port49d was stopped and started again with %s; it was away %s and listening again at the end of that", map[string]string{"in": "the router in the inventory", "out": "the router taken out of the inventory"}[v.inv], away.Round(100*time.Millisecond))}
	lines = append(lines, admitted...)
	if err != nil {
		return lines, err
	}
	if !l98AdmittedIs(admitted, want) {
		return lines, fmt.Errorf("port49d's log does not say it admitted %d devices after the restart", want)
	}
	return lines, nil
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
	// The rule every other lab run takes before a cell: the stop file and the free disk. A halt, so the note is written.
	if err := v.guard(); err != nil {
		v.halt("lab_guard", err)
		return false
	}
	v.closePaste()
	v.closeHeld()
	v.portLogins = 0 // the daemon starts again with new tokens
	v.l.down()
	v.l.resetForRedeploy()
	if err := v.writeConfig(); err != nil {
		v.halt("config_not_written", err)
		return false
	}
	if err := v.writeInventory(in); err != nil {
		v.halt("inventory_not_written", err)
		return false
	}
	v.l.cfgOverride = v.cfgPath
	if v.deployRouter != nil { // the fake router's test plays the deploy
		return v.deployRouter()
	}
	// The bridge exists once the topology is deployed; the daemon starts inside deploy, so the rule goes in first when the
	// bridge is already there and again after.
	v.l.deploy()
	if v.l.err != nil {
		v.halt("deploy_failed", v.l.err)
		return false
	}
	v.addSecondAddress()
	if v.xe && !v.quietConsole() {
		return false
	}
	return true
}

// quietConsole is the lab scaffolding `no logging console` on IOS XE: the router logs to the console and the messages
// bury the prompt a console login waits for. It is pushed over SSH once the launcher has reported "Startup complete",
// not put in the startup config: the vrnetlab launcher holds the serial console until it reads CVAC-4-CONFIG_DONE there,
// and with console logging off that line may never come (run 1: the console was silent in every IOS XE cell). It is not
// the shipped file, and the config is saved only by the save check (l98_save_test.go).
func (v *l98Env) quietConsole() bool {
	done := false
	for end := time.Now().Add(3 * time.Minute); !done && time.Now().Before(end); time.Sleep(5 * time.Second) {
		ids, _ := exec.Command("docker", "ps", "-a", "--filter", "name="+v.l.p.node, "--format", "{{.Names}}").Output()
		for _, n := range strings.Fields(string(ids)) {
			logs, _ := exec.Command("docker", "logs", "--tail", "200", n).CombinedOutput()
			done = done || l98StartupComplete(string(logs))
		}
	}
	if !done {
		v.halt("startup_complete_not_seen", fmt.Errorf("the launcher did not report \"Startup complete\" within 3 minutes of the router answering SSH"))
		return false
	}
	c, err := v.open()
	if err != nil {
		v.halt("console_scaffold_failed", err)
		return false
	}
	defer c.Close()
	if !v.config(c) {
		v.halt("console_scaffold_failed", fmt.Errorf("no configuration mode to push `no logging console` in"))
		return false
	}
	from := len(c.transcript())
	if c.send("no logging console") != nil {
		v.halt("console_scaffold_failed", fmt.Errorf("`no logging console` could not be sent"))
		return false
	}
	_, _, ok := v.waitPrompt(c, from, 30*time.Second)
	from = len(c.transcript())
	if c.send("end") == nil {
		_, _, _ = v.waitPrompt(c, from, 30*time.Second)
	}
	if !ok {
		v.halt("console_scaffold_failed", fmt.Errorf("the router did not answer `no logging console`"))
		return false
	}
	if !v.scaffoldNoted {
		v.scaffoldNoted = true
		v.n.fact("Lab scaffolding on IOS XE: `no logging console`, pushed over SSH after the launcher reported \"Startup complete\" (it is not in the startup file, which would hold the launcher's console). It is not the shipped file.")
	}
	return true
}

func (v *l98Env) closePaste() {
	if v.pasteC != nil {
		v.pasteC.Close()
		v.pasteC = nil
	}
}

// l98OpenRetryWait is the wait between the three tries of a login; a test of the harness on a fake router shortens it.
var l98OpenRetryWait = 10 * time.Second

// open opens break-glass over SSH and waits for the exec prompt.
func (v *l98Env) open() (*cliConn, error) {
	var c *cliConn
	var err error
	for try := 0; try < 3; try++ {
		if c, err = v.l.sshCLI(breakglassUser, breakglassPassword); err == nil {
			break
		}
		time.Sleep(l98OpenRetryWait)
	}
	if err != nil {
		return nil, err
	}
	if v.arriveFn != nil {
		return v.arriveFn(c)
	}
	return v.arrive(c)
}

// classifyLine is the grading in use: L98's, or the one a platform sets.
func (v *l98Env) classifyLine(said string) string {
	if v.classify != nil {
		return v.classify(said)
	}
	return l98Classify(said)
}

// arrive takes a break-glass SSH session that was opened to where the cells use it: it waits for the prompt, raises a session
// that arrived at the user prompt, and takes the paging off.
func (v *l98Env) arrive(c *cliConn) (*cliConn, error) {
	c.prompt = v.node + "#"
	if _, err := c.expect(60*time.Second, v.node+"#", v.node+">"); err != nil {
		c.Close()
		return nil, err
	}
	// A switch with no `aaa authorization exec` line may give the user prompt: `enable` with the startup file's password
	// raises it, and the session must stand at `#` before anything is typed, or the cell cannot read the config.
	needEnable, aerr := l98ArrivalAction(v.node, c.transcript())
	if aerr != nil {
		c.Close()
		return nil, aerr
	}
	arrival, outcome := "#", ""
	if needEnable {
		arrival = ">"
		outcome, _ = l96EnableFlow(c, v.node, breakglassPassword, nil, 30*time.Second)
	}
	if !v.arrivalShown {
		v.arrivalShown = true
		v.n.fact(l98ArrivalFact(arrival, outcome))
	}
	if needEnable && outcome != "raised" {
		c.Close()
		return nil, fmt.Errorf("the session arrived at the user prompt and `enable` did not raise it (%s)", outcome)
	}
	_, _ = c.sendExpect("terminal length 0", 30*time.Second, v.node+"#")
	return c, nil
}

// waitPrompt waits for the device to answer the line typed after from: the echo, its words, and a prompt. said is the
// words between, masked; prompt is the last line.
func (v *l98Env) waitPrompt(c *cliConn, from int, within time.Duration) (said, prompt string, ok bool) {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		seg := c.transcript()[from:]
		said, prompt, ok := l98PromptOf(seg, v.node)
		if v.promptOf != nil { // a platform whose prompt L98's matcher cannot read (XR's starts with the card)
			said, prompt, ok = v.promptOf(seg, v.node)
		}
		if ok {
			return v.n.mask(said), prompt, true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return "", "", false
}

// lastBytes is a note sentence with the last bytes the switch sent, escape codes shown as they are, scrubbed and masked as
// l96Raw does: a failed wait is never guessed at.
func (v *l98Env) lastBytes(where, text string) string {
	clean, _ := l96Scrub(text, withRunSecrets(v.x.n.secrets))
	if len(clean) > 400 {
		clean = clean[len(clean)-400:]
	}
	return fmt.Sprintf("%s: the last bytes the switch sent were %s", where, v.n.mask(l96Raw(clean, 400)))
}

// config puts a session in configuration mode and says so only when the prompt is a configuration prompt.
func (v *l98Env) config(c *cliConn) bool {
	if v.enterConfig != nil {
		return v.enterConfig(c)
	}
	cmd := "configure"
	if v.xe {
		cmd = "configure terminal"
	}
	from := len(c.transcript())
	if c.send(cmd) != nil {
		return false
	}
	_, prompt, ok := v.waitPrompt(c, from, 60*time.Second)
	return ok && strings.Contains(prompt, "(config")
}

// recs are port49d's records for this router since off.
func (v *l98Env) recs(off int64) []l98Rec {
	var out []l98Rec
	for _, r := range v.l.recordsSince(off) {
		if rec, ok := l98RecordOf(r, v.node, v.addr); ok {
			out = append(out, rec)
		}
	}
	return out
}

// records are the same as "event verdict reason" words.
func (v *l98Env) records(off int64) []string {
	var out []string
	for _, r := range v.recs(off) {
		out = append(out, r.Words)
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
		said, _, ok := v.waitPrompt(c, from, l98LineWait)
		l.Took, l.Said = time.Since(t0), said
		if !ok {
			l.Verdict = "no_answer"
			o.Lines = append(o.Lines, l)
			return
		}
		l.Verdict = v.classifyLine(said)
		if l.Verdict == "asked" && v.answerAsked != nil {
			l.Said += v.answerAsked(c)
		}
		if o.Port49d == "running" {
			time.Sleep(l98Settle)
			l.Records = v.records(off)
			l.Verdict = l98WithRecords(l.Verdict, l.Records)
		}
		o.Lines = append(o.Lines, l)
	}
}

// configText reads the running config over a session.
func (v *l98Env) configText(c *cliConn) (string, bool) {
	_, _ = c.sendExpect("end", 30*time.Second, v.node+"#")
	from := len(c.transcript())
	if c.send("show running-config") != nil {
		return "", false
	}
	said, _, ok := v.waitPrompt(c, from, l98ConfigWait)
	return said, ok && strings.Contains(said, "hostname ")
}

// readBack reads the running config. The pasting session is tried first; a router whose command authorization now
// refuses break-glass is read with port49d stopped, and the cell says so. With gone, lines are a back-out whose `no`
// lines must be gone.
func (v *l98Env) readBack(c *cliConn, o *l98Obs, lines []string, gone bool) {
	raw, ok := "", false
	if c != nil {
		raw, ok = v.configText(c)
	}
	o.ReadBackHow = ""
	if !ok {
		err := v.x.admin(func(a *cliConn) error {
			raw, ok = v.configText(a)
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
	raw, ok := v.configText(c)
	good, why := l98EmptyConfig(raw)
	if !ok || !good {
		v.n.fact("the router did not start empty (" + orWhy(why) + "), so the cell is NOT MEASURED")
		return false
	}
	if !v.xe && !strings.Contains(raw, "enable password") {
		// The EOS startup file sets the enable password A2 needs; its line is proved here, not three deploys later.
		v.n.fact("the switch's running config shows no `enable password` line, so the startup file's line was not taken and the cell is NOT MEASURED")
		return false
	}
	if v.xe {
		// Held from before the paste, so that a console check afterwards can end this session and start a login that is
		// new. If it cannot be held in cell C, the first one, the run stops there: every later IOS XE cell needs it and
		// would spend a deploy to say so. Later cells run on; their console checks are NOT MEASURED.
		if !v.holdConsole() && v.cell("C") == nil {
			v.halt("console_not_held", fmt.Errorf("the console could not be held on the first IOS XE router (cell C); see the note's console line"))
			return false
		}
	}
	return true
}

// closeHeld closes the held console, if any.
func (v *l98Env) closeHeld() {
	if v.held != nil {
		v.held.Close()
	}
	v.held, v.resetOK = nil, false
}

// holdConsole logs break-glass in on the console, while the router has no AAA, and keeps the connection.
func (v *l98Env) holdConsole() bool {
	v.closeHeld()
	con, _, session, missing := v.x.consoleLogin(breakglassUser, breakglassPassword, nil)
	if missing != "" || !session {
		v.n.fact("the console could not be held from before the paste (" + orWhy(missing) + "), so its checks after the paste are NOT MEASURED")
		if missing == "" {
			con.Close()
		}
		return false
	}
	v.held = &con
	return true
}

// clearConsoleLine resets the console line from an SSH session: `clear line console 0` and its confirmation.
func (v *l98Env) clearConsoleLine(c *cliConn) bool {
	// An exec command: leave configuration mode first, and type it only where the exec prompt shows.
	if !l98AtExecPrompt(v.node, c.transcript()) {
		from := len(c.transcript())
		if c.send("end") != nil {
			return false
		}
		if _, err := c.expectFrom(from, 30*time.Second, v.node+"#"); err != nil {
			return false
		}
	}
	if !l98AtExecPrompt(v.node, c.transcript()) {
		return false
	}
	from := len(c.transcript())
	if c.send("clear line console 0") != nil {
		return false
	}
	out, err := c.expectFrom(from, 30*time.Second, "[confirm]", v.node+"#")
	if err != nil {
		return false
	}
	if strings.Contains(out, "[confirm]") && c.send("") != nil {
		return false
	}
	_, err = c.expectFrom(from, 30*time.Second, v.node+"#")
	return err == nil && l98Classify(v.n.mask(c.transcript()[from:])) != "refused"
}

// resetConsole ends whatever the held console is in and shows that the next login on it is a new one. On a session left
// logged in it types `exit`; on a prompt that is already waiting (a question asked under an older configuration) it
// resets the line from SSH (via, or a new break-glass session when via is nil). The proof is the reset in the text the
// console shows afterwards (l98ConsoleWasReset); a console already standing at "Press RETURN to get started" has asked no
// question yet, so it needs none. A step that cannot show this is NOT MEASURED, and the reason goes in the note.
func (v *l98Env) resetConsole(label string, via *cliConn) bool {
	if v.held == nil {
		v.n.fact(label + ": the console was not held from before the change, so a new login cannot be shown")
		return false
	}
	c := v.held
	kind, _ := l96WaitEnd(c, v.node, 0, 3*time.Second)
	before := c.transcript()
	switch kind {
	case "return":
		v.resetOK = true
		return true
	case ">", "#":
		if c.send("exit") != nil {
			return false
		}
	default:
		if !v.xe {
			// A waiting `login:` on EOS counts as new only because nothing in the switch's config changes between Dstop's
			// steps, so an older prompt cannot have been decided under another config; nothing here depends on when EOS asks AAA.
			v.resetOK = kind == "login"
			return v.resetOK
		}
		if via != nil {
			if !v.clearConsoleLine(via) {
				v.n.fact(label + ": `clear line console 0` was not accepted over the open session")
				return false
			}
		} else {
			s, err := v.resetSession()
			if err != nil {
				v.n.fact(label + ": no SSH session to reset the console line (" + v.x.say(err.Error()) + ")")
				return false
			}
			ok := v.clearConsoleLine(s)
			s.Close()
			if !ok {
				v.n.fact(label + ": `clear line console 0` was not accepted")
				return false
			}
		}
	}
	l96WaitEnd(c, v.node, len(before), 30*time.Second)
	after := c.transcript()
	if !l98ConsoleWasReset(v.node, before, after) {
		v.x.words(label+": the console did not show a reset", after[len(before):])
		return false
	}
	if !v.xe && !v.exitShown {
		// The run itself tells whether a login prompt after `exit` is a new login: the switch's words are kept once.
		v.exitShown = true
		v.x.words(label+": what the EOS console showed after `exit` (the first time)", after[len(before):])
	}
	v.resetOK = true
	return true
}

// resetSession opens the SSH session that resets the console line when no open one can. With port49d up and the default login
// list in, port49 refuses break-glass over SSH, so a port49 user's new session is tried first (its commands are authorized by
// port49); otherwise, and when that login fails, break-glass's (with port49d stopped the router's own users are asked, and a
// port49 user is not one of them).
func (v *l98Env) resetSession() (*cliConn, error) {
	if v.x.cur == "base" {
		if user, ok := l98PortUserFor(v.portLogins); ok {
			v.portLogins++
			if tok, err := v.l.loginToken(user); err == nil {
				if s, _, _, err := v.x.sshOpen(user, tok); err == nil {
					return s, nil
				}
			}
		}
	}
	return v.open()
}

// stepProof says whether the state a step claims was shown for that very step: port49's records since off, and whether
// something listens on port 49 now.
func (v *l98Env) stepProof(need string, off int64) bool {
	return l98StepProved(need, v.records(off), l96Accepts())
}

func (v *l98Env) base(id string) l98Obs {
	return l98Obs{ID: id, Platform: v.sel, Inventory: v.inv, Port49d: "running", Want: len(v.lines), ConsoleOff: v.conOff}
}

func (v *l98Env) add(o l98Obs) {
	if v.halted != "" && o.Missing == "" {
		o.Missing = v.halted
	}
	v.keepCellRecords(o.ID)
	v.cells = append(v.cells, o)
	v.logf("%s", l98CellLogLine(o))
}

// l98CellLogLine says what a cell did, in the run's log: the lines it typed (an A2b cell types its back-out lines), and only the
// facts that apply to it, so a cell that worked does not read like a failure.
func l98CellLogLine(o l98Obs) string {
	lines, refused := o.Lines, len(o.refused())
	if o.ID == "A2b" {
		lines = o.BackOutLines
		refused = 0
		for _, l := range lines {
			if l.Verdict == "refused" {
				refused++
			}
		}
	}
	out := fmt.Sprintf("cell %s done: %d lines typed, %d refused", o.ID, len(lines), refused)
	if o.ReadBack != "" {
		out += ", config read back: " + o.ReadBack
	}
	if o.Missing != "" {
		out += fmt.Sprintf(", stopped early: %s", o.Missing)
	}
	return out
}

// keepDir is this platform's folder in the run's private directory, where what the next deploy would overwrite is copied.
func (v *l98Env) keepDir() (string, error) {
	base, err := labPrivateSub("l98")
	if err != nil {
		return "", err
	}
	// A partial run (TestL98A2) has its tag in the folder name, so it never overwrites a full run's files or another partial run's.
	dir := filepath.Join(base, "kept-"+v.sel+v.keepTag)
	return dir, os.MkdirAll(dir, 0o700)
}

// keepFile writes name into keepDir (0600) and says whether it did. A failure is a fact in the note, never a halt: the copy is
// for questions asked later. A second run on the same platform and TMPDIR overwrites these files: copy them out between runs.
func (v *l98Env) keepFile(name string, data []byte) bool {
	dir, err := v.keepDir()
	if err == nil && v.keepGuard != nil {
		data, err = v.keepGuard(name, data)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, name), data, 0o600)
	}
	if err != nil {
		v.n.fact(fmt.Sprintf("The copy %s could not be kept: %v.", name, err))
		return false
	}
	return true
}

// keepCellRecords copies the decision log as it stands when the cell ends, mint records left out, because the next deploy
// overwrites it.
func (v *l98Env) keepCellRecords(id string) {
	v.keepFile("cell-"+id+"-records.jsonl", l98KeepRecords(v.l.recordsSince(0)))
}

// keepConsoleWindow keeps what a console login typed at `at` can be explained from: every port49 record from 5 s before it to
// 60 s after, every line port49d wrote to its own log from errOff (taken before the step before it) to the end of the window,
// and what the console printed. Waits out the window first.
func (v *l98Env) keepConsoleWindow(name string, at time.Time, errOff int64, console string) {
	if d := time.Until(at.Add(l98ConsoleWindowAfter)); d > 0 {
		time.Sleep(d + time.Second)
	}
	recs := l98RecordsInWindow(v.l.recordsSince(0), at, l98ConsoleWindowBefore, l98ConsoleWindowAfter)
	var kept, notKept []string
	note := func(what string, ok bool) {
		if ok {
			kept = append(kept, what)
		} else {
			notKept = append(notKept, what)
		}
	}
	note("port49 records", v.keepFile(name+"-records.jsonl", l98KeepRecords(recs)))
	var own []byte
	raw, rerr := os.ReadFile(v.l.errPath)
	readable := rerr == nil && errOff >= 0 && errOff <= int64(len(raw))
	if readable {
		own = raw[errOff:]
	}
	note("port49d's own log", readable && v.keepFile(name+"-port49d.log", own))
	note("the console's words", v.keepFile(name+"-console.txt", []byte(console)))
	v.n.fact(l98WindowFact(name, at, recs, kept, notKept) + " The files are in the run's private folder; a second run on this platform overwrites them.")
}

// skip is a cell that could not run.
func (v *l98Env) skip(id, why string) {
	o := v.base(id)
	o.Missing = why
	v.add(o)
}

// pasteCell is the common cell: a fresh router, a paste of lines, optional checks, a read-back, the proofs. keep leaves
// the pasting session open for the follow-up cell. after runs between the paste and the read-back (which may stop port49d).
type l98PasteSpec struct {
	id       string
	in       bool
	running  bool
	lines    []string
	keep     bool
	readBack bool
	after    func(c *cliConn, o *l98Obs, off int64)
	oneWrite []string // set: the file with its comments, sent in one write instead of line by line (cell F)
}

func (v *l98Env) pasteCell(s l98PasteSpec) {
	if !v.fresh(s.in) {
		v.skip(s.id, v.halted)
		return
	}
	o := v.base(s.id)
	o.Want = len(s.lines)
	if s.oneWrite != nil {
		o.Want = 1
	}
	o.Inventory = v.inv
	startOK := l96Accepts()
	if !s.running {
		if err := v.l.stopDaemon(); err != nil {
			v.halt("port49d_not_controllable", err)
			v.skip(s.id, v.halted)
			return
		}
		o.Port49d = "stopped"
		startOK = !l96Accepts()
	}
	off := v.l.mark()
	c, err := v.open()
	if err != nil {
		v.halt("no_break_glass_session", err)
		v.skip(s.id, v.halted)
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
	if s.oneWrite != nil {
		v.pasteOneWrite(c, s.oneWrite, &o)
	} else {
		v.paste(c, s.lines, &o)
	}
	if s.after != nil && len(o.noAnswer()) == 0 {
		s.after(c, &o, off)
	}
	if s.readBack && len(o.noAnswer()) == 0 {
		v.readBack(c, &o, v.lines, false)
	} else if !s.readBack {
		o.ReadBack = "not_read"
	}
	endOK := l96Accepts() == s.running
	all := v.records(off)
	switch {
	case o.Port49d == "stopped":
		o.StateOK = startOK && endOK
	default:
		proved, _ := l98InventoryProved(o.Inventory, all)
		if !proved && o.Inventory == "in" && v.l.daemon != nil {
			// A router that never reached port49 proves nothing; one login asks it.
			if cc, err := v.open(); err == nil {
				cc.Close()
				time.Sleep(l98Settle)
				proved, _ = l98InventoryProved(o.Inventory, v.records(off))
			}
		}
		o.StateOK = proved && startOK && endOK
	}
	if s.keep {
		v.pasteC = c
	} else {
		c.Close()
	}
	v.n.fact(fmt.Sprintf("cell %s took %s.", o.ID, time.Since(start).Round(time.Second)))
	v.add(o)
}

// ---------------------------------------------------------------------------------------------------------------------
// The cells
// ---------------------------------------------------------------------------------------------------------------------

func (v *l98Env) run() {
	for _, id := range l98Cells(v.sel) {
		if v.only != nil && !v.only[id] {
			continue // a partial run (TestL98A2): the other cells are not run
		}
		v.t.Logf("lab: cell %s", id)
		switch id {
		case "C":
			v.pasteCell(l98PasteSpec{id: "C", in: true, running: false, lines: v.lines, readBack: true})
			if c := v.cell("C"); c == nil || gradeL98Cell(*c, l98Run{Platform: v.sel}).Outcome != "PASS" {
				// The control did not pass: every other cell is NOT MEASURED, so none is deployed.
				v.halt("control_did_not_pass", fmt.Errorf("cell C did not pass"))
			}
		case "B":
			// B is only observed, so it is not read back: reading it would stop port49d before B1 starts from the lockout.
			v.pasteCell(l98PasteSpec{id: "B", in: true, running: true, lines: v.legacy})
			if o := v.cell("B"); o != nil {
				v.refusedB = len(o.refused()) > 0
			}
			v.closePaste()
		case "B1":
			v.cellB1()
		case "A":
			v.pasteCell(l98PasteSpec{id: "A", in: false, running: true, lines: v.lines, keep: true, readBack: true})
		case "A1":
			v.cellA1()
		case "A2":
			v.cellA2()
		case "D":
			v.pasteCell(l98PasteSpec{id: "D", in: true, running: true, lines: v.dLines, readBack: true, after: v.dAfter})
		case "G":
			v.cellG()
		case "Dstop":
			v.cellDstop()
		case "F":
			v.cellF()
		}
	}
	if v.only != nil {
		// A partial run (TestL98A2) is graded and written by its own test, as observed: finish98 grades without Partial, every
		// cell would be "control_not_run" and a row named L98 would be written.
		return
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

// lockout is what break-glass gets over SSH (and on the IOS XE console) before the router is taken out of the inventory.
func (v *l98Env) lockout(o *l98Obs) {
	c, _, kind, err := v.x.sshOpen(breakglassUser, breakglassPassword)
	switch {
	case err != nil && kind == "refused":
		o.LockoutSSH = "refused_login"
	case err != nil:
		o.LockoutSSH = "unknown"
	default:
		from := len(c.transcript())
		o.LockoutSSH = "unknown"
		off := v.l.mark()
		if c.send("show running-config | include hostname") == nil {
			if said, _, ok := v.waitPrompt(c, from, 60*time.Second); ok {
				o.LockoutSSH = "worked"
				// A denied command can print only port49's message: port49's own record decides too.
				time.Sleep(l98Settle)
				if l98WithRecords(l98Classify(said), v.records(off)) == "refused" {
					o.LockoutSSH = "commands_refused"
				}
			}
		}
		c.Close()
	}
	if v.xe {
		o.LockoutConsole = v.consoleBreakGlass()
	}
}

// consoleBreakGlass logs break-glass in on the IOS XE console: "config", "level1", "refused" or "unknown".
func (v *l98Env) consoleBreakGlass() string {
	// A new login, proved by consoleStep's reset: an old prompt that has waited since boot would be a login decided under
	// the old configuration.
	s := v.consoleStep("break-glass on the console", breakglassUser, breakglassPassword)
	switch s.Result {
	case "refused":
		return "refused"
	case "in":
	default:
		return "unknown"
	}
	var lo l96Obs
	lo.Level, lo.Config = -1, "not_tried"
	v.x.look(v.held, &lo)
	switch {
	case lo.Config == "entered":
		return "config"
	case lo.Missing == "":
		return "level1"
	}
	return "unknown"
}

// cellB1: the same router, out of the inventory now, from a lockout that was shown; the locked-out operator logs in and
// pastes the whole file again.
func (v *l98Env) cellB1() {
	b := v.cell("B")
	if b == nil || v.halted != "" {
		v.skip("B1", "b_did_not_run")
		return
	}
	v.closePaste()
	if !v.refusedB {
		o := v.base("B1")
		o.NotNeeded = true
		v.add(o)
		return
	}
	o := v.base("B1")
	o.Want = len(v.lines)
	v.lockout(&o)
	console := "on the console: " + o.LockoutConsole
	if o.LockoutConsole == "" {
		console = "the console was not tried here (it is tried on IOS XE only)"
	}
	v.n.fact(fmt.Sprintf("B1, before the inventory change: break-glass over SSH: %s; %s.", strings.ReplaceAll(o.LockoutSSH, "_", " "), console))
	lines, err := v.setInventory(false)
	v.n.fact("B1, the change of inventory: " + strings.Join(lines, " | "))
	if err != nil {
		v.halt("inventory_not_changed", err)
		v.skip("B1", v.halted)
		return
	}
	o.Inventory = v.inv
	time.Sleep(l98RouterOwnWait)
	v.n.fact(l98OwnWaitFact("B1", l98RouterOwnWait))
	off := v.l.mark()
	start := time.Now()
	c, err := v.openDiagnosed("B1")
	if err != nil {
		v.n.fact("B1: " + v.x.say(err.Error()))
		o.Missing = "no_break_glass_session_after_the_inventory_change"
		v.add(o)
		return
	}
	if !v.config(c) {
		c.Close()
		o.Missing = "no_configuration_mode"
		v.add(o)
		return
	}
	v.paste(c, v.lines, &o)
	if len(o.noAnswer()) == 0 {
		v.readBack(c, &o, v.lines, false)
	}
	o.StateOK, _ = l98InventoryProved("out", v.records(off))
	c.Close()
	v.n.fact(fmt.Sprintf("cell B1 took %s.", time.Since(start).Round(time.Second)))
	v.add(o)
}

// accessChecks: a port49 user over SSH, retried for the window in which the router answers by itself after it failed to
// reach port49, and on IOS XE break-glass on the console.
func (v *l98Env) accessChecks(o *l98Obs) {
	o.PortUser = "unknown"
	kept := false // the device's words for a command that did not work are kept once
	arrivalNoted := false
	first := true // the level goes in the note once, not at every retry
	deadline := time.Now().Add(l98FirstRec)
	for {
		// Every login is a new user with a token not used before: a token port49 has spent is refused the second time, and
		// that would read as a refusal of a login that worked.
		user, ok := l98PortUserFor(v.portLogins)
		if !ok {
			v.n.fact("the lab's nine port49 users for this router were used up before port49 recorded a command; the port49 login stays as it was last read")
			break
		}
		v.portLogins++
		tok, err := v.l.loginToken(user)
		if err != nil {
			v.halt("no_seed_token", err)
			break
		}
		off := v.l.mark()
		c, arrival, kind, err := v.x.sshOpen(user, tok)
		if err == nil && arrival != "" {
			// A port49 user must also be able to work: after the last line only that user can finish and save. The command
			// must be one port49 recorded as permitted for this user, so a local answer cannot count.
			o.PortUser = "in_command_unproved"
			if !arrivalNoted {
				arrivalNoted = true
				v.n.fact(fmt.Sprintf("%s: the port49 user %s arrived at %q over SSH.", o.ID, user, arrival))
			}
			if arrival == ">" {
				// A port49 user lands at the privileged prompt where port49 answers priv-lvl=15 (L16, EOS: `leaf1#`,
				// `show privilege` says 15). At the user prompt the grant did not take, and the shipped file is at fault.
				// It blames the file only where port49 recorded permitting the session: otherwise the router's own
				// answer came first and says nothing about the file.
				time.Sleep(l98Settle)
				o.PortUser = "in_user_mode_unproved"
				for _, r := range v.recs(off) {
					if r.User == user && strings.HasPrefix(r.Words, "authorize_session permit") {
						o.PortUser = "in_user_mode"
					}
				}
				c.Close()
				break
			}
			// Before the command: no pager, and the level in the note. Their own commands are authorized too, so the
			// mark for the command's record is taken after both: their permits can never count for it.
			tl0 := len(c.transcript())
			tl0ok := c.send("terminal length 0") == nil
			if tl0ok {
				_, _, tl0ok = v.waitPrompt(c, tl0, 30*time.Second)
			}
			if !tl0ok {
				// The first command already gets no prompt: its bytes are the evidence, and the `show` is not typed.
				if !kept {
					kept = true
					v.n.fact(v.lastBytes(o.ID+", the port49 user's `terminal length 0`", c.transcript()[tl0:]))
				}
				o.PortUser = "in_no_prompt_first"
				c.Close()
				if time.Now().After(deadline) {
					break
				}
				time.Sleep(20 * time.Second)
				continue
			}
			if first {
				lvl, _ := v.x.readLevel(c)
				v.n.fact(fmt.Sprintf("%s: the port49 user %s: `show privilege` says %d.", o.ID, user, lvl))
			}
			first = false
			time.Sleep(l98Settle) // their records are in the log before the mark is taken
			off = v.l.mark()
			from := len(c.transcript())
			if c.send("show running-config | include hostname") == nil {
				said, _, ok := v.waitPrompt(c, from, 60*time.Second)
				// Always the bytes the switch sent: `said` leaves out the first line and is empty without a prompt, so
				// the echoed command can never be read as an answer.
				words := c.transcript()[from:]
				if !ok && !kept {
					v.n.fact(o.ID + ": no prompt came back within 60 s of the port49 user's command.")
				}
				time.Sleep(l98Settle)
				permitted, denied := false, false
				for _, r := range v.recs(off) {
					if r.User == user && strings.HasPrefix(r.Words, "authorize_command permit") {
						permitted = true
					}
					if r.User == user && strings.HasPrefix(r.Words, "authorize_command") && !strings.HasPrefix(r.Words, "authorize_command permit") {
						denied = true
					}
				}
				switch {
				case ok && permitted && l98Classify(said) == "accepted" && strings.Contains(said, "hostname"):
					o.PortUser = "in"
				case denied || ok && l98Classify(said) == "refused":
					o.PortUser = "in_command_refused"
				case !ok && permitted:
					// port49 allowed it and the answer never ended at a prompt we know: say so, never "not recorded".
					o.PortUser = "in_no_prompt"
				}
				if o.PortUser != "in" && !kept {
					kept = true
					v.n.fact(v.lastBytes(o.ID+", the port49 user's command", words))
				}
			}
			c.Close()
			if o.PortUser == "in_command_unproved" && !time.Now().After(deadline) {
				time.Sleep(20 * time.Second) // the router may have answered by itself: try again for the window
				continue
			}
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
	if v.xe {
		o.Console = v.consoleBreakGlass()
	}
}

// dAfter is what D must also show, between the last line and the read-back: a port49 login, the console, and what the
// pasting session can still do (a level-15 command, last of all, recorded).
func (v *l98Env) dAfter(c *cliConn, o *l98Obs, off int64) {
	v.accessChecks(o)
	o.LastCmd = "unknown"
	from := len(c.transcript())
	if c.send("end") == nil {
		_, _, _ = v.waitPrompt(c, from, 30*time.Second)
	}
	// The answer counts only with port49's own record for break-glass's command: a router answering by itself is "unknown".
	cmdOff := v.l.mark()
	from = len(c.transcript())
	if c.send("show running-config | include hostname") == nil {
		if said, _, ok := v.waitPrompt(c, from, 60*time.Second); ok {
			time.Sleep(l98Settle)
			var permit, deny bool
			for _, r := range v.recs(cmdOff) {
				if r.User == breakglassUser && strings.HasPrefix(r.Words, "authorize_command permit") {
					permit = true
				}
				if r.User == breakglassUser && strings.HasPrefix(r.Words, "authorize_command") && !strings.HasPrefix(r.Words, "authorize_command permit") {
					deny = true
				}
			}
			switch {
			case deny: // port49's denial decides, whatever the router printed (it may print only the server's message)
				o.LastCmd = "refused"
			case l98Classify(said) == "accepted" && permit:
				o.LastCmd = "worked"
			}
		}
	}
	// Last of all: who can save, and whether the startup config then holds the file's AAA lines.
	v.saveCheck(c, o)
}

// cellA1: the router joins the inventory after the paste. The pasting session is asked for a command until port49 has
// recorded one, a port49 user logs in over SSH, and on IOS XE break-glass logs in on the console.
func (v *l98Env) cellA1() {
	a := v.cell("A")
	o := v.base("A1")
	if a == nil || v.halted != "" || v.pasteC == nil {
		v.skip("A1", "a_did_not_leave_a_session")
		return
	}
	lines, err := v.setInventory(true)
	v.n.fact("A1, the change of inventory: " + strings.Join(lines, " | "))
	v.n.fact("A1: while the router was not in the inventory, port49d counted a strike against it for each connection it declined and refused its next ones (internal/daemon/server/conn.go, from the code, not measured here). That memory is lost when port49d is restarted. A running port49d that picks up the change by itself could refuse the router for up to 5 s more (`limits.malformed_backoff_max`), so the time to the first record below may be shorter than after such a change.")
	if err != nil {
		v.halt("inventory_not_changed", err)
		v.skip("A1", v.halted)
		return
	}
	// The mark is taken after the restart: a record the router caused just before port49d applied the change (an
	// unadmitted_source) must not land in A1's window. The time port49d was listening again is kept for the wait.
	off := v.l.mark()
	o.Inventory = v.inv
	reloadAt := v.reloadAt

	// The pasting session, asked for a command until port49 has recorded one: a first answer may be the router's own.
	o.PasteSession = "unknown"
	deadline := time.Now().Add(l98FirstRec)
	for time.Now().Before(deadline) {
		from := len(v.pasteC.transcript())
		if v.pasteC.send("show clock") != nil {
			o.PasteSession = "closed"
			break
		}
		said, _, ok := v.waitPrompt(v.pasteC, from, 60*time.Second)
		time.Sleep(l98Settle)
		var seen bool
		var words []string
		for _, r := range v.recs(off) {
			words = append(words, r.Words)
			if strings.HasPrefix(r.Words, "authorize_command") && r.User != "" {
				o.PasteUser, seen = r.User, true
			}
		}
		if ok && seen {
			o.PasteSession = "worked"
			if l98WithRecords(l98Classify(said), words) == "refused" {
				o.PasteSession = "refused"
			}
			break
		}
		if !ok {
			o.PasteSession = "closed"
			break
		}
		time.Sleep(10 * time.Second)
	}
	// The pasting session is still open here: who can save, before it is closed.
	if v.pasteC != nil && o.PasteSession != "closed" {
		v.saveCheck(v.pasteC, &o)
	}
	v.closePaste()

	v.accessChecks(&o)
	recs := v.recs(off)
	var words []string
	for _, r := range recs {
		words = append(words, r.Words)
	}
	d, foundFirst := l98FirstRecordAfter(recs, reloadAt)
	if foundFirst {
		o.FirstRecordIn = d
	}
	o.StateOK, _ = l98InventoryProved("in", words)
	v.n.fact(fmt.Sprintf("A1: %s; the pasting session was then %s; port49 saw the pasting session as user %q.",
		l98FirstRecordWords(o.FirstRecordIn, foundFirst, l98FirstRec), o.PasteSession, o.PasteUser))
	v.add(o)
}

// cellA2: the router leaves the inventory again and the back-out is pasted in a new break-glass session.
func (v *l98Env) cellA2() {
	if v.halted != "" || v.cell("A1") == nil {
		v.skip("A2", "a1_did_not_run")
		return
	}
	o := v.base("A2")
	if v.conOff {
		o.NotNeeded = true
		v.add(o)
		return
	}
	lines, err := v.setInventory(false)
	v.n.fact("A2, the change of inventory: " + strings.Join(lines, " | "))
	if err != nil {
		v.halt("inventory_not_changed", err)
		v.skip("A2", v.halted)
		return
	}
	o.Inventory = v.inv
	time.Sleep(l98RouterOwnWait)
	v.n.fact(l98OwnWaitFact("A2", l98RouterOwnWait))
	off := v.l.mark()
	start := time.Now()
	c, err := v.openDiagnosed("A2")
	if err != nil {
		v.n.fact("A2: " + v.x.say(err.Error()))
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
	check := v.backOut
	if v.xe {
		v.paste(c, v.backOut, &o)
		o.Want = len(v.backOut)
	} else {
		// The enable password is in the startup file; the two console lines go on, are read back as on, then come off.
		if raw, ok := v.configText(c); !ok || !strings.Contains(raw, "enable ") || !(strings.Contains(raw, "enable password") || strings.Contains(raw, "enable secret")) {
			c.Close()
			o.Missing = "enable_password_not_on_the_switch"
			v.add(o)
			return
		}
		if !v.config(c) {
			c.Close()
			o.Missing = "no_configuration_mode"
			v.add(o)
			return
		}
		o.Want = len(v.eosOn) + len(v.eosOff)
		v.paste(c, v.eosOn, &o)
		if len(o.noAnswer()) == 0 && len(o.refused()) == 0 {
			if raw, ok := v.configText(c); ok {
				o.MidReadBack = "all"
				if bad := l98NotShown(raw, v.eosOn); len(bad) > 0 {
					o.MidReadBack = "missing"
				}
			}
			if v.config(c) {
				mid := o.Lines
				o.Lines = nil
				v.paste(c, v.eosOff, &o)
				for i := range o.Lines {
					o.Lines[i].N += len(mid)
				}
				o.Lines = append(mid, o.Lines...)
			}
		}
		check = v.eosOff
	}
	if len(o.noAnswer()) == 0 && len(o.Lines) == o.Want {
		v.readBack(c, &o, check, true)
	}
	// On EOS the proposed whole back-out is tried after the two console lines went on and off cleanly, and is its own row.
	var backOut *l98Obs
	if !v.xe && len(o.noAnswer()) == 0 && len(o.refused()) == 0 && o.ReadBack == "all" {
		b := v.eosBackOut(c)
		backOut = &b
	}
	o.StateOK, _ = l98InventoryProved("out", v.records(off))
	c.Close()
	v.n.fact(fmt.Sprintf("cell A2 took %s.", time.Since(start).Round(time.Second)))
	v.add(o)
	switch {
	case backOut != nil:
		v.add(*backOut)
	case !v.xe:
		v.skip("A2b", "a2_did_not_turn_the_console_lines_on_and_off_cleanly")
	}
}

// eosBackOut is the EOS back-out, row A2b: the whole of what the file added, undone with `no`, in the exact reverse of the new
// paste order (l98EOSAAABackOut). The shipped file and the README give no such back-out for EOS (only for the two console
// lines), so these lines are a proposal for the reference config, observed here and never part of L98's result. Every line's
// answer is kept, the config is read back for any `aaa `, `tacacs-server` or `ip tacacs` line, and then break-glass logs in
// over SSH and on the console and tries configuration mode, as before the paste. c is A2's pasting session (break-glass over
// SSH, the router out of the inventory).
func (v *l98Env) eosBackOut(c *cliConn) l98Obs {
	o := v.base("A2b")
	lines := l98EOSAAABackOut(v.lines)
	o.BackOutWant = len(lines)
	v.n.fact(fmt.Sprintf("A2b, the back-out of the whole file on this switch is not in the shipped file or the README, so these %d lines are a proposal for the reference config (the file's top-level lines undone with `no`, in the exact reverse of the new paste order): %s.", len(lines), strings.Join(lines, " | ")))
	if len(lines) == 0 || !v.config(c) {
		o.BackOutWant = 0
		o.Missing = "back_out_not_run_no_configuration_mode"
		return o
	}
	ao := v.base("A2b")
	v.paste(c, lines, &ao)
	o.BackOutLines = ao.Lines
	if len(ao.noAnswer()) > 0 || len(ao.Lines) < len(lines) {
		// A line that got no answer ends the paste: what was done so far is in the row, and the checks below are not made.
		return o
	}
	if raw, ok := v.configText(c); ok {
		o.BackOutRead = "all"
		if still := l98AAAStillShown(raw); len(still) > 0 {
			o.BackOutRead, o.BackOutStill = "missing", still
		}
	}
	o.AfterSSH = v.afterBackOutSSH()
	o.AfterConsole = v.afterBackOutConsole()
	return o
}

// afterBackOutSSH logs break-glass in over SSH and tries configuration mode: "config", "refused" (the login), "no_config_mode"
// or "unknown". arrive raises a session that came in at the user prompt with `enable`.
func (v *l98Env) afterBackOutSSH() string {
	s, err := v.open()
	if err != nil {
		v.n.fact("A2b, afterwards, break-glass over SSH: " + v.x.say(err.Error()))
		if l96SSHKind(err.Error()) == "refused" {
			return "refused"
		}
		return "unknown"
	}
	defer s.Close()
	if v.config(s) {
		return "config"
	}
	return "no_config_mode"
}

// afterBackOutConsole is the same on the console: "config", "refused", "no_config_mode" or "unknown". Break-glass arrives on an
// EOS console at level 1, so `enable` with the startup file's password comes first, as arrive does over SSH.
func (v *l98Env) afterBackOutConsole() string {
	con, _, session, missing := v.x.consoleLogin(breakglassUser, breakglassPassword, nil)
	if missing != "" {
		v.n.fact("A2b, afterwards, break-glass on the console: " + missing)
		return "unknown"
	}
	if !session {
		return "refused"
	}
	v.closeHeld()
	v.held = &con
	t := *con.cliConn
	t.in = nlWriter{w: con.cliConn.in, nl: con.nl}
	t.prompt = v.node + "#"
	if l96EndKind(v.node, con.transcript()) == ">" {
		if outcome, _ := l96EnableFlow(&t, v.node, breakglassPassword, nil, 30*time.Second); outcome != "raised" {
			v.n.fact("A2b, afterwards, break-glass on the console arrived at the user prompt and `enable` did not raise it (" + outcome + ").")
			return "no_config_mode"
		}
	}
	if v.config(&t) {
		return "config"
	}
	return "no_config_mode"
}

// consoleStep is one console login at a stopping point: the user, the password typed, and what the console did.
func (v *l98Env) consoleStep(label, user, pw string) l98Step {
	s := l98Step{Label: label, Result: "unknown"}
	// A new login on the held console, shown by its reset; otherwise the step is NOT MEASURED. A reset made by the caller
	// (while its SSH session was still open) is used once.
	if !v.resetOK && !v.resetConsole(label, nil) {
		return s
	}
	v.resetOK = false
	con := v.held
	callerSaid := v.resetOKByCaller
	v.resetOKByCaller = false
	// Wake it and read what it shows. "Press RETURN" and a first silence are woken again, with each line ending.
	shape, tail := "", ""
	stepFrom := len(con.transcript()) // what this step saw is the text after here, and the line it began on
	typedUser := false                // this step typed the user name at a login prompt
	var asked []string                // what the console asked for and this step typed, in order
	// IOS XE stands at `Username:` only where a caller said so (B1's diagnosis, after the lockout check); an Enter pressed there
	// would be an empty user name, as on EOS.
	if tr := con.transcript(); (!v.xe && (l96EndKind(v.node, tr) == "login" || l96EndKind(v.node, tr) == "password")) || (v.xe && callerSaid && l96EndKind(v.node, tr) == "login") {
		// EOS after a refused login stands at `login:` with no new text to come. Waiting for some and pressing Enter would send
		// an empty user name, which EOS answers with a password prompt: the name is typed here, at the prompt it stands at.
		// A console that stands at a password prompt this step did not raise gets nothing typed at all (below).
		shape, tail = "question", tr[max(0, len(tr)-300):]
	}
	standing := shape == "question" // the prompt it stands at is already read: nothing is pressed to wake it
	pressed := false                // this step pressed Enter to see a prompt
	for try := 0; try < 4 && !standing; try++ {
		from := len(con.transcript())
		if try > 0 {
			if try == 2 {
				con.nl = "\r"
			}
			if con.send("") != nil {
				break
			}
			pressed = true
		}
		_, tail = l96WaitEnd(con, v.node, from, l98ConsoleLook)
		if shape = l98ConsoleShape(v.node, tail); shape != "silent" && shape != "return" {
			break
		}
	}
	if !v.xe && pressed && shape == "question" && l96EndKind(v.node, tail) == "password" {
		// With nothing known about the prompt, one Enter was pressed, and EOS took it as an empty user name and asks for a
		// password. None goes out for nobody: an empty line leaves that prompt and brings `login:` back.
		from := len(con.transcript())
		if con.send("") != nil {
			return s
		}
		var k string
		k, tail = l96WaitEnd(con, v.node, from, 30*time.Second)
		if k != "login" {
			v.x.words(label+": the Enter pressed to see the prompt raised a password prompt for an empty name, and leaving it did not bring a login prompt", tail)
			return s
		}
		v.n.fact(label + ": the Enter pressed to see the prompt was taken as an empty user name and raised a password prompt; an empty line left it, and the console is at the login prompt again.")
	}
	v.n.fact(fmt.Sprintf("%s: before the user name was typed the console showed %q (%s).", label, v.n.mask(l98PromptBefore(v.node, tail)), shape))
	switch shape {
	case "open_user", "open_priv":
		// A prompt with no question asked, on a line that was just reset: the console is open. Its level is read; the next
		// reset ends the session.
		lvl, _ := v.x.readLevel(con)
		s.Result, s.Level, s.Open = "in", lvl, true
		s.Note = l98AskedWords(nil) // nothing was asked, so nothing was typed: the row must not say a wrong password was
		return s
	case "question":
	default:
		v.x.words(label+": the console showed neither a question nor a prompt ("+shape+")", con.transcript())
		return s
	}
	// A question: answer it with the user and the wrong password, as an operator who typed it wrong would.
	for q := 0; q < 3; q++ {
		kind := l96EndKind(v.node, tail)
		from := len(con.transcript())
		switch kind {
		case "login":
			if con.send(user) != nil {
				return s
			}
			typedUser = true
			asked = append(asked, "a user name")
		case "password":
			// Only at a password prompt just read at the end of the console's output and, on EOS, one that follows the name
			// this step typed: a password prompt that was there already, or that an empty name raised, is not its question.
			if !l98MaySendPassword(v.node, tail) || (!v.xe && !typedUser) {
				v.x.words(label+": a password prompt this step did not raise, so no password was typed", tail)
				return s
			}
			if con.send(pw) != nil {
				return s
			}
			asked = append(asked, "a password")
		default:
			v.x.words(label+": a prompt that is neither login nor password", tail)
			return s
		}
		var k string
		k, tail = l96WaitEnd(con, v.node, from, 60*time.Second)
		if kind == "password" || k == ">" || k == "#" || k == "" {
			switch l96ConsoleLoginResult(v.node, tail) {
			case "session":
				lvl, _ := v.x.readLevel(con)
				s.Result, s.Level, s.Note = "in", lvl, l98AskedWords(asked)
			case "refused":
				// On EOS a refusal counts only if this step's own text shows the user name at the login prompt.
				if !v.xe && !l98ShowsUserTyped(con.transcript(), stepFrom, user) {
					v.x.words(label+": a login that showed no user name typed at the prompt, so it is not a refusal", tail)
					return s
				}
				s.Result, s.Note = "refused", l98AskedWords(asked)
				// The console's own words, masked, in every state: they are the evidence of what refused it.
				v.x.words(label+", the console's words after the refusal", tail)
			default:
				v.x.words(label+": after the password", tail)
			}
			return s
		}
	}
	return s
}

// cellG (IOS XE): on a router with no AAA, `aaa new-model` alone, and a console login with a wrong password and with a
// name that is no account; then the same with the default login list in force, port49d up and stopped. Observed.
func (v *l98Env) cellG() {
	if !v.fresh(true) {
		v.skip("G", v.halted)
		return
	}
	o := v.base("G")
	off := v.l.mark()
	c, err := v.open()
	if err != nil {
		v.halt("no_break_glass_session", err)
		v.skip("G", v.halted)
		return
	}
	if !v.emptyStart(c) || !v.config(c) {
		c.Close()
		o.Missing = "router_not_ready"
		v.add(o)
		return
	}
	// The console was logged in (held) before `aaa new-model` goes in; each step below ends it and shows a new login.
	if v.held == nil {
		c.Close()
		o.Missing = "console_not_held_before_aaa_new_model"
		v.add(o)
		return
	}
	v.paste(c, []string{"aaa new-model"}, &o)
	if len(o.refused()) > 0 || len(o.noAnswer()) > 0 {
		c.Close()
		o.Missing = "aaa_new_model_not_accepted"
		v.add(o)
		return
	}
	// This first SSH session stays open for the whole cell. It was opened before `aaa new-model`, so it is at level 15;
	// a session opened afterwards may arrive at level 1 (no `aaa authorization exec` line), and with the default login list
	// in force and port49d running break-glass is not let in over SSH at all. Every console reset goes through it, from the
	// exec prompt.
	defer c.Close()
	wrong := v.x.wrong
	if !v.resetConsole("after `aaa new-model` alone", c) {
		o.Steps = append(o.Steps, l98Step{Label: "after `aaa new-model` alone, break-glass with a wrong password on the console", Result: "unknown"})
		v.add(o)
		return
	}
	o.Steps = append(o.Steps, l98OpenLabelled(v.consoleStep("after `aaa new-model` alone, break-glass with a wrong password on the console", breakglassUser, wrong), "the first time"))
	if !v.resetConsole("after `aaa new-model` alone, a second login", c) {
		o.Steps = append(o.Steps, l98Step{Label: "after `aaa new-model` alone, a name that is no account with a wrong password on the console", Result: "unknown"})
		v.add(o)
		return
	}
	o.Steps = append(o.Steps, l98OpenLabelled(v.consoleStep("after `aaa new-model` alone, a name that is no account with a wrong password on the console", "l98-nobody", wrong), "the second time"))

	// The servers and the group, then the default login list, over the same session.
	if !v.config(c) {
		o.Missing = "no_configuration_mode_for_the_default_login_list"
		v.add(o)
		return
	}
	// The file's own blocks for the servers, the group and the default login list, in the file's order: nothing else.
	var setup []string
	for _, b := range l98Blocks(v.lines) {
		if h := b[0]; strings.HasPrefix(h, "tacacs server ") || strings.HasPrefix(h, "aaa group server tacacs+ ") || strings.HasPrefix(h, "aaa authentication login default ") {
			setup = append(setup, b...)
		}
	}
	v.paste(c, setup, &o)
	if len(o.refused()) > 0 || len(o.noAnswer()) > 0 {
		o.Missing = "the_default_login_list_was_not_accepted"
		v.add(o)
		return
	}
	// The line is reset from exec mode over the open session (resetConsole leaves configuration mode first).
	if !v.resetConsole("with the default login list in force and port49d running", c) {
		o.Steps = append(o.Steps, l98Step{Label: "with the default login list in force and port49d running, a wrong password on the console", Result: "unknown", Need: "port49_up"})
		v.add(o)
		return
	}
	stepOff := v.l.mark()
	step := v.consoleStep("with the default login list in force and port49d running, a wrong password on the console", breakglassUser, wrong)
	time.Sleep(l98Settle)
	step.Need, step.Proved = "port49_up", v.stepProof("port49_up", stepOff)
	o.Steps = append(o.Steps, step)
	if err := v.l.stopDaemon(); err != nil {
		v.halt("port49d_not_controllable", err)
		o.Missing = v.halted
		v.add(o)
		return
	}
	if !v.resetConsole("with the default login list in force and port49d stopped", c) {
		o.Steps = append(o.Steps, l98Step{Label: "with the default login list in force and port49d stopped, a wrong password on the console", Result: "unknown", Need: "stopped"})
		v.add(o)
		return
	}
	stepOff = v.l.mark()
	step = v.consoleStep("with the default login list in force and port49d stopped, a wrong password on the console", breakglassUser, wrong)
	step.Need, step.Proved = "stopped", v.stepProof("stopped", stepOff)
	o.Steps = append(o.Steps, step)
	base, cerr := v.l.configPath()
	if cerr == nil {
		cerr = v.l.startDaemonWith(base, true)
	}
	if cerr != nil {
		v.halt("port49d_not_restarted", cerr)
	}
	o.StateOK = true // the states are the cell's steps; port49d's own is the daemon port, read per step
	_ = off
	v.add(o)
}

// cellDstop (EOS): order D, stopped before its last line, which is the line that turns command authorization on: break-glass
// over SSH and on the console with port49d up, stopped and answering ERROR. Observed.
func (v *l98Env) cellDstop() {
	if len(v.dLines) < 2 {
		v.skip("Dstop", "order_d_too_short")
		return
	}
	spec := l98PasteSpec{id: "Dstop", in: true, running: true, lines: v.dLines[:len(v.dLines)-1], readBack: false}
	if !v.fresh(true) {
		v.skip("Dstop", v.halted)
		return
	}
	o := v.base("Dstop")
	o.Want = len(spec.lines)
	off := v.l.mark()
	c, err := v.open()
	if err != nil {
		v.halt("no_break_glass_session", err)
		v.skip("Dstop", v.halted)
		return
	}
	if !v.emptyStart(c) || !v.config(c) {
		c.Close()
		o.Missing = "router_not_ready"
		v.add(o)
		return
	}
	// The console is logged in before the paste and ended before each check: a console left logged in since boot must not
	// count as "in".
	if !v.holdConsole() {
		c.Close()
		o.Missing = "console_not_held_before_the_paste"
		v.add(o)
		return
	}
	v.paste(c, spec.lines, &o)
	c.Close()
	if len(o.refused()) > 0 || len(o.noAnswer()) > 0 {
		o.Missing = "paste_failed_before_the_stop"
		v.add(o)
		return
	}
	for _, st := range []struct{ state, label, need string }{{"up", "port49d up", "port49_up"}, {"stopped", "port49d stopped", "stopped"}, {"error", "port49d answering ERROR", "port49_error"}} {
		if !v.x.enter(st.state) {
			o.Missing = "state_" + st.state + "_not_entered"
			break
		}
		stepOff := v.l.mark()
		var errOff int64 // port49d's own log, from before the SSH step: the window around the console reaches back past it
		if fi, err := os.Stat(v.l.errPath); err == nil {
			errOff = fi.Size()
		}
		step := l98Step{Label: "SSH, " + st.label, Result: "unknown", Need: st.need}
		sshKind := ""
		if sc, _, kind, err := v.x.sshOpen(breakglassUser, breakglassPassword); err == nil {
			step.Result = "in"
			if lvl, ok := v.x.readLevel(sc); ok {
				step.Level = lvl // what an operator asks first: how far in does it get
			}
			sc.Close()
		} else {
			sshKind = kind
			// The error ends "what it said was: ...": the switch's own words, scrubbed and masked. The grade does not
			// depend on them.
			v.x.words("Dstop, SSH, "+st.label+", the error", err.Error())
		}
		time.Sleep(l98Settle)
		sshRecs, listening := v.records(stepOff), l96Accepts()
		step.Proved = l98StepProved(st.need, sshRecs, listening)
		if sshKind != "" {
			step.Result = l98SSHResult(sshKind, st.need, step.Proved)
			if f := l98SSHKindFact(st.label, step.Result, sshKind); f != "" {
				v.n.fact(f)
			}
		}
		o.Steps = append(o.Steps, step)
		v.n.fact(l98StepFact(step, sshRecs, listening))
		sshProved := step.Proved
		stepOff = v.l.mark()
		typed := time.Now()
		step = v.consoleStep("console, "+st.label, breakglassUser, breakglassPassword)
		time.Sleep(l98Settle)
		if st.need == "port49_error" {
			// The step with no record of its own on EOS run 2: what it can be explained from is kept, and its records are read
			// after the window (a late record is then a record), not 0.5 s after the console answered.
			words := ""
			if v.held != nil {
				words = v.n.mask(v.held.transcript())
			}
			v.keepConsoleWindow("dstop-console-error", typed, errOff, words)
		}
		consRecs, listening := v.records(stepOff), l96Accepts()
		var why string
		step.Need = st.need
		step.Proved, why = l98ConsoleStepProof(st.need, sshProved, listening, consRecs)
		o.Steps = append(o.Steps, step)
		v.n.fact(l98StepFact(step, consRecs, listening))
		if why != "" {
			v.n.fact("Dstop, " + step.Label + ": " + why + ".")
		}
		if st.need == "port49_error" && len(consRecs) == 0 {
			// Told apart by waiting: the SSH step before it ran into 60 s, and a switch can skip a server for a while after a
			// timeout. A second console login, now more than 60 s after the last one, is a fact only, never graded.
			again := v.l.mark()
			second := v.consoleStep("console, "+st.label+", again after the wait", breakglassUser, breakglassPassword)
			time.Sleep(l98Settle)
			v.n.fact(l98StepFact(second, v.records(again), l96Accepts()))
		}
	}
	v.x.faultOn = false
	v.x.toBase()
	proved, _ := l98InventoryProved("in", v.records(off))
	o.StateOK = proved
	v.add(o)
}

// cellF (every image): the whole file, with its comments and in order D, sent in one write as a person pastes it,
// router in the inventory, port49d running. It is graded like D (a port49 login, the console, the last command) and the
// configuration is compared with the file afterwards: a refused or lost line is a FAIL that names it.
func (v *l98Env) cellF() {
	v.pasteCell(l98PasteSpec{id: "F", in: true, running: true, lines: v.dLines, oneWrite: v.dRaw, readBack: true, after: v.dAfter})
	if o := v.cell("F"); o != nil {
		for _, n := range o.NotShown {
			if n >= 1 && n <= len(v.lines) {
				o.NotShownText = append(o.NotShownText, v.n.mask(v.lines[n-1]))
			}
		}
	}
}

// pasteOneWrite sends raw (the file with its comments) in a single write and reads what the device did with all of it.
func (v *l98Env) pasteOneWrite(c *cliConn, raw []string, o *l98Obs) {
	pasteOff := v.l.mark()
	from := len(c.transcript())
	t0 := time.Now()
	if _, err := fmt.Fprint(c.in, strings.Join(raw, "\n")+"\n"); err != nil {
		o.Lines = []l98Line{{N: 1, Text: "the whole file in one write", Verdict: "no_answer"}}
		return
	}
	// The last command of the file: the device must have echoed it, or it has not read the whole write yet.
	lastCmd := ""
	for i := len(raw) - 1; i >= 0 && lastCmd == ""; i-- {
		if t := strings.TrimSpace(raw[i]); t != "" && !strings.HasPrefix(t, "!") && !strings.HasPrefix(t, "#") {
			lastCmd = t
		}
	}
	// Done when the last command has been echoed, the transcript ends at a prompt and has stopped growing: the device's own
	// words, not a timer, end it.
	deadline, last, still := time.Now().Add(l98OneWrite), -1, 0
	for time.Now().Before(deadline) && still < 30 {
		seg := c.transcript()[from:]
		if ln := l96LastLine(seg); len(seg) == last && strings.Contains(seg, lastCmd) && strings.HasPrefix(ln, v.node) && strings.HasSuffix(strings.TrimSpace(ln), "#") {
			still++
		} else {
			still = 0
		}
		last = len(seg)
		time.Sleep(100 * time.Millisecond)
	}
	l := l98Line{N: 1, Text: fmt.Sprintf("the whole file, %d lines with its comments, in one write", len(raw)), Took: time.Since(t0)}
	if still < 30 {
		l.Verdict = "no_answer"
	} else {
		seg := v.n.mask(c.transcript()[from:])
		// The verdict is the refusals read off the lines the device printed as its own: never the whole transcript, which holds
		// the file's comments echoed back, and they quote what a refusal looks like.
		l.Verdict, o.PasteRefused = l98PasteVerdict(seg, v.node)
		var refused []string
		for _, r := range o.PasteRefused {
			refused = append(refused, r.Words)
		}
		l.Said = strings.Join(refused, " / ")
	}
	o.Lines = []l98Line{l}
	// Does the device ask port49 about comment lines? port49 never records the command, so it is counted: the file ends with
	// comments after the line that turns command authorization on, and every authorize_command record in the window is one
	// of them (that line itself is not asked about, being the one that turns it on).
	time.Sleep(l98Settle)
	asked, denied := 0, 0
	for _, r := range v.recs(pasteOff) {
		if strings.HasPrefix(r.Words, "authorize_command") {
			asked++
			if !strings.HasPrefix(r.Words, "authorize_command permit") {
				denied++
			}
		}
	}
	finished := l98PasteFinished(l.Verdict, len(o.PasteRefused))
	if f := l98CommentFact(l98TrailingComments(raw), asked, denied, finished); f != "" {
		v.n.fact(f)
	}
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
	v.n.fact("Not covered: TLS, a hardware console, a login by line password, a port49 host that is silent instead of resetting the connection, and a second port49d (the lab has one, so a router that two servers know of is not tried: the operator changes the inventory on every port49d the router uses).")
	entry := l98Entry(v.sel)
	v.n.cell(entry, g.Verdict, orWhy(g.Why), "")
	if g.Verdict == l96NotMeasured {
		v.t.Errorf("%s is NOT MEASURED on %s: %s", entry, v.sel, g.Why)
	}
	if g.Verdict == "FAIL" {
		v.t.Errorf("%s FAIL on %s: %s", entry, v.sel, g.Why)
	}
}

// l98OrderFact is the note's sentence about which order each cell pastes, from the data: the file's own lines against order D.
func l98OrderFact(v *l98Env) string {
	newOrder := map[bool]string{
		true:  "servers and group; console block; login and exec lists; enable line; accounting; `commands 1` and `7`; `config-commands`; `commands 15` last",
		false: "servers and group; default login and exec lists; enable line; accounting; `commands all` last",
	}[v.xe]
	probe := " A probe on IOS XE 17.13.01a chose the new order: at the three stops tried in it, break-glass could reach level 15 over SSH with port49d stopped; with the enable line ahead of the default login list, a paste that stopped between them left break-glass at level 1 over SSH, with port49d up or stopped. The new order is: " + newOrder + "."
	if l98FileIsOrderD(v.lines, v.dLines) {
		return fmt.Sprintf("The file has %d lines, and they are in the new order: the order was measured (cells D, F and the stop pass) before the files took it. Cells C and A (and A1 and A2 after A) paste the file as it is; %s the same lines. Cell B pastes the order the files had in commit f5c8f341 (%s), which is kept so that B still shows the lockout the files warn of; B1 then pastes the shipped file, in the new order, onto what B's broken-off paste left, which is an operator with half of the old file who pastes the new one.%s%s", len(v.lines), l98NewOrderCells(v.sel), l98LegacyWords(v.xe), l98DstopNote(v.sel), probe)
	}
	return fmt.Sprintf("The file has %d lines. In this run, cells C, B and A paste the file in its own order, as of the commit above; %s the same lines in the new order.%s%s", len(v.lines), l98NewOrderCells(v.sel), l98DstopNote(v.sel), probe)
}

// l98LegacyWords says what the order of commit f5c8f341 was like, for the platform: it differs between IOS XE and EOS.
func l98LegacyWords(xe bool) string {
	if xe {
		return "the lines that turn command authorization on before accounting and the console block, and the enable line last"
	}
	return "the enable line second, right after the login list, and the line that turns command authorization on before accounting; EOS has no console block"
}
