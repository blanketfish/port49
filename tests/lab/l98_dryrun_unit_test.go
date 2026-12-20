//go:build lab

package lab

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A dry run of everything the probe does before its first deploy, for both IOS XE images, starting as a real run starts
// (`root` and `labYAML` empty). No docker, no sudo, no setcap. It also checks the level-1 password is a run secret: it is
// never in the note's words.
func TestL98StopPassDryRunBeforeTheFirstDeploy(t *testing.T) {
	for _, sel := range []string{"iosxe", "iosxe1718", "eos"} {
		t.Run(sel, func(t *testing.T) {
			tmp := l98DryRoot(t)
			t.Setenv("TMPDIR", t.TempDir())
			oldRoot, oldYAML, oldInit := root, labYAML, l98GlobalInit
			root, labYAML = "", ""
			t.Cleanup(func() { root, labYAML, l98GlobalInit = oldRoot, oldYAML, oldInit })
			l98GlobalInit = func() error {
				root = tmp
				raw, err := os.ReadFile(filepath.Join(root, "tests", "lab", "port49d-lab.yaml"))
				labYAML = string(raw)
				return err
			}
			rows, _, err := selectPlatforms(sel)
			if err != nil || len(rows) != 1 {
				t.Fatalf("%s: %v %v", sel, rows, err)
			}
			v, e, l := l98Prepare(t, rows[0])
			v.stopsBegin()
			if old, err := l98OrderOldFor(v.lines); err != nil || len(old) != len(v.dLines) {
				t.Errorf("the old order has %d lines, the new %d: %v", len(old), len(v.dLines), err)
			}
			// The config the probe's port49d runs: the port49 users have an enable token; the note's own facts replaced L98's.
			if err := v.writeConfig(); err != nil {
				t.Fatalf("config: %v", err)
			}
			if cfg, err := os.ReadFile(v.cfgPath); err != nil || !strings.Contains(string(cfg), "username: alice01, enable: true}") {
				t.Errorf("the probe's port49d config gives alice01 no enable token: %v", err)
			}
			for _, f := range e.n.facts {
				if strings.Contains(f, "C, B, A, D, G and F") || strings.Contains(f, "Changing the inventory") {
					t.Errorf("a fact about L98's cells is in the probe's note: %.80s", f)
				}
			}
			if v.lvl1pw == "" || strings.Contains(v.n.mask("password "+v.lvl1pw), v.lvl1pw) {
				t.Error("the level-1 password is empty or not masked")
			}
			note := strings.Replace(l98Notes[sel], "L98-", "L98-stops-", 1)
			if note == l98Notes[sel] || !strings.HasPrefix(note, "L98-stops-") {
				t.Errorf("the probe's note would be %q", note)
			}
			if !slices.ContainsFunc(e.n.facts, func(s string) bool { return strings.HasPrefix(s, "Expected before the run.") }) {
				t.Error("the expected results are not in the note before the run")
			}
			l.removeStaged()
		})
	}
}

// l98DryRoot is a stand-in for the repository root that a real run finds: the tree's files are linked in, and the one
// directory the harness writes under root (tests/lab/logs) is the test's own. Nothing is written outside the temp dir.
//
// A test of the harness on IOS XE plays the file with the console's own lists turned on, the file L98 measured, unless it
// chose for itself (l98ShippedConsole): most of these tests are about that file's cells.
func l98DryRoot(t *testing.T) string {
	t.Helper()
	if os.Getenv(l98ConsoleListsEnv) == "" {
		t.Setenv(l98ConsoleListsEnv, "on")
	}
	real, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	for _, rel := range []string{"deploy", "docs"} {
		if err := os.Symlink(filepath.Join(real, rel), filepath.Join(tmp, rel)); err != nil {
			t.Fatal(err)
		}
	}
	lab := filepath.Join(tmp, "tests", "lab")
	if err := os.MkdirAll(filepath.Join(lab, "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"configs", "topologies", "port49d-lab.yaml", "inventory-lab.yaml"} {
		if err := os.Symlink(filepath.Join(real, "tests", "lab", rel), filepath.Join(lab, rel)); err != nil {
			t.Fatal(err)
		}
	}
	return tmp
}

// The guard every other lab run takes (the stop file, free disk) is taken before each cell: a halt, not a crash, so the note
// is still written, and no deploy follows it.
func TestL98GuardHaltsBeforeADeploy(t *testing.T) {
	tmp := l98DryRoot(t)
	t.Setenv("TMPDIR", t.TempDir())
	oldRoot, oldYAML, oldInit := root, labYAML, l98GlobalInit
	root, labYAML = "", ""
	t.Cleanup(func() { root, labYAML, l98GlobalInit = oldRoot, oldYAML, oldInit })
	l98GlobalInit = func() error {
		root = tmp
		raw, err := os.ReadFile(filepath.Join(root, "tests", "lab", "port49d-lab.yaml"))
		labYAML = string(raw)
		return err
	}
	rows, _, err := selectPlatforms("iosxe")
	if err != nil || len(rows) != 1 {
		t.Fatalf("%v %v", rows, err)
	}
	// An image that does not exist, so that if the guard ever stops working the deploy stops by itself instead of starting a
	// real containerlab topology without the lab lock.
	rows[0].image = "port49-test/no-such-image:none"
	v, _, l := l98Prepare(t, rows[0])
	// A clear lab passes the guard.
	if err := labGuardAt(filepath.Join(tmp, "no-such-sentinel"), tmp, 1); err != nil {
		t.Errorf("a clear lab: %v", err)
	}
	// With the stop file there, the next cell does not start: fresh halts and deploys nothing.
	sentinel := filepath.Join(tmp, "stop")
	if err := os.WriteFile(sentinel, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	v.guard = func() error { return labGuardAt(sentinel, tmp, 1) }
	if v.fresh(true) {
		t.Fatal("fresh went on with the stop file there")
	}
	if v.halted != "lab_guard" || l.deployed {
		t.Errorf("halted %q, deployed %v", v.halted, l.deployed)
	}
}

// A dry run of everything TestL98 does before its first deploy, for each platform, starting as a real run starts: with
// `root` and `labYAML` empty, because initGlobal sets them. No docker, no sudo and no setcap; the private directory is the
// test's. This is the test that would have caught `open deploy/device-aaa/...: no such file` in a unit test that set root
// itself.
func TestL98DryRunBeforeTheFirstDeploy(t *testing.T) {
	for _, sel := range []string{"eos", "iosxe", "iosxe1718"} {
		t.Run(sel, func(t *testing.T) {
			tmp := l98DryRoot(t)
			t.Setenv("TMPDIR", t.TempDir())
			oldRoot, oldYAML, oldInit := root, labYAML, l98GlobalInit
			root, labYAML = "", ""
			t.Cleanup(func() { root, labYAML, l98GlobalInit = oldRoot, oldYAML, oldInit })
			// What a real run's initGlobal sets, without its binary check and setcap.
			l98GlobalInit = func() error {
				root = tmp
				raw, err := os.ReadFile(filepath.Join(root, "tests", "lab", "port49d-lab.yaml"))
				labYAML = string(raw)
				return err
			}
			rows, _, err := selectPlatforms(sel)
			if err != nil || len(rows) != 1 {
				t.Fatalf("%s: %v %v", sel, rows, err)
			}
			v, e, l := l98Prepare(t, rows[0])
			if root != tmp || labYAML == "" {
				t.Fatalf("the set-up did not run first: root %q", root)
			}
			// The inventory with the router in and out, and the config.
			for _, in := range []bool{true, false} {
				if err := v.writeInventory(in); err != nil {
					t.Errorf("inventory in=%v: %v", in, err)
				}
			}
			if err := v.writeConfig(); err != nil {
				t.Errorf("config: %v", err)
			}
			if len(v.lines) == 0 || len(v.dLines) != len(v.lines) || len(v.dRaw) < len(v.dLines) {
				t.Errorf("rendered %d lines, order D %d, with comments %d", len(v.lines), len(v.dLines), len(v.dRaw))
			}
			if v.xe && len(v.backOut) == 0 || !v.xe && (len(v.eosOn) == 0 || len(v.eosOff) == 0) {
				t.Error("no back-out lines")
			}
			if l.cfgOverride == "" {
				t.Error("no port49d config for the cells")
			}
			if !v.xe {
				// The EOS startup file and topology are staged, with a run-time hash, in the private directory.
				if l.topoOverride == "" || len(l.stagedFiles) != 2 {
					t.Fatalf("topology %q, staged %v", l.topoOverride, l.stagedFiles)
				}
				topo, err := os.ReadFile(l.topoOverride)
				if err != nil || !strings.Contains(string(topo), "startup-config: "+l.stagedFiles[0]) {
					t.Errorf("the staged topology does not name the staged startup file: %v", err)
				}
				cfg, err := os.ReadFile(l.stagedFiles[0])
				if err != nil || strings.Contains(string(cfg), l98HashPlaceholder) || !strings.Contains(string(cfg), "enable password sha512 $6$") {
					t.Errorf("the staged startup file has no run-time hash: %v", err)
				}
				if !strings.HasPrefix(l.stagedFiles[0], os.TempDir()) {
					t.Errorf("staged outside the temp dir: %s", l.stagedFiles[0])
				}
			} else if l.topoOverride != "" || len(l.stagedFiles) != 0 {
				t.Errorf("IOS XE stages nothing: %q %v", l.topoOverride, l.stagedFiles)
			}
			if len(e.n.facts) < 3 {
				t.Errorf("the note's opening facts: %d", len(e.n.facts))
			}
			l.removeStaged()
		})
	}
}

// freeLoopbackAddr is a free high port on 127.0.0.1.
func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// The restart is run for real: port49d is built into a temp dir and started unprivileged with the config L98 writes, its
// listeners moved to free loopback ports and its spool and token files into the temp dir. The inventory goes in, out and in
// again through the real setInventory, and port49d's own log must name the right count each time. No docker, no sudo, no
// setcap, no port 49 and no port 9049.
func TestL98SetInventoryRestartsTheRealPort49d(t *testing.T) {
	v, _, _ := l98RealPort49d(t)
	// out, in, out: the count port49d names is the inventory file's, each time.
	for _, step := range []struct {
		in   bool
		want string
	}{{false, "6 devices admitted"}, {true, "7 devices admitted"}, {false, "6 devices admitted"}} {
		lines, err := v.setInventory(step.in)
		if err != nil {
			t.Fatalf("in=%v: %v\n%s", step.in, err, strings.Join(lines, "\n"))
		}
		if !slices.ContainsFunc(lines, func(s string) bool { return strings.Contains(s, step.want) }) || !strings.Contains(lines[0], "was away") {
			t.Errorf("in=%v: want %q in %v", step.in, step.want, lines)
		}
		if v.reloadAt.IsZero() {
			t.Error("the time port49d was listening again was not kept")
		}
	}
}

// l98RealPort49d builds port49d into a temp dir and starts it unprivileged with the config L98 writes, on free loopback
// ports and with its spool and token files in the temp dir. It is stopped when the test ends.
func l98RealPort49d(t *testing.T) (*l98Env, *l88Env, *lab) {
	t.Helper()
	realRoot, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "port49d")
	build := exec.Command("go", "build", "-o", bin, "./cmd/port49d")
	build.Dir = realRoot
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building port49d: %v\n%s", err, out)
	}
	tmp := l98DryRoot(t)
	t.Setenv("TMPDIR", t.TempDir())
	oldRoot, oldYAML, oldInit, oldBin := root, labYAML, l98GlobalInit, daemonBin
	root, labYAML, daemonBin = "", "", bin
	t.Cleanup(func() { root, labYAML, l98GlobalInit, daemonBin = oldRoot, oldYAML, oldInit, oldBin })
	l98GlobalInit = func() error {
		root = tmp
		raw, err := os.ReadFile(filepath.Join(root, "tests", "lab", "port49d-lab.yaml"))
		labYAML = string(raw)
		return err
	}
	rows, _, err := selectPlatforms("iosxe")
	if err != nil || len(rows) != 1 {
		t.Fatalf("%v %v", rows, err)
	}
	v, e, l := l98Prepare(t, rows[0])
	listen, metrics := freeLoopbackAddr(t), freeLoopbackAddr(t)
	work := t.TempDir()
	v.swaps = [][2]string{
		{`listen: "0.0.0.0:49"`, `listen: "` + listen + `"`},
		{`metrics_listen: "` + metricsAddr + `"`, `metrics_listen: "` + metrics + `"`},
		{"spool_path: " + spoolPath, "spool_path: " + filepath.Join(work, "spool.jsonl")},
		{"seed_token_file: /tmp/port49-lab-tokens.jsonl", "seed_token_file: " + filepath.Join(work, "tokens.jsonl")},
	}
	l.tacacsOverride, l.metricsOverride = listen, metrics
	l.cfgOverride = v.cfgPath
	if err := v.writeConfig(); err != nil {
		t.Fatal(err)
	}
	if err := v.writeInventory(true); err != nil {
		t.Fatal(err)
	}
	base, err := l.configPath()
	if err == nil {
		err = l.startDaemonWith(base, false)
	}
	if err != nil {
		t.Fatalf("the first start: %v", err)
	}
	t.Cleanup(func() { _ = l.stopDaemon() })
	return v, e, l
}

// The probe stops port49d at each stop and starts it again: the real binary must stop listening, listen again, and mint new
// tokens, so that the probe's port49 user counter starts over (a spent token is refused, which would read as a refusal).
func TestL98ProbeTogglesTheRealPort49d(t *testing.T) {
	v, _, l := l98RealPort49d(t)
	listening := func() bool {
		c, err := net.DialTimeout("tcp", l.tacacs(), 2*time.Second)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	if !listening() {
		t.Fatal("port49d is not listening after its first start")
	}
	user, _ := l98PortUserFor(0)
	before, err := l.loginToken(user)
	if err != nil {
		t.Fatal(err)
	}
	// The same calls probeStop makes: stop, look, start again.
	if err := l.stopDaemon(); err != nil {
		t.Fatal(err)
	}
	if listening() {
		t.Error("port49d still listens after it was stopped")
	}
	base, err := l.configPath()
	if err == nil {
		err = l.startDaemonWith(base, true)
	}
	if err != nil {
		t.Fatalf("the restart: %v", err)
	}
	v.portLogins = 0
	if !listening() {
		t.Error("port49d does not listen after the restart")
	}
	after, err := l.loginToken(user)
	if err != nil {
		t.Fatal(err)
	}
	if after == before {
		t.Error("the restart minted the same token: a spent token would be offered again")
	}
}

// A dry run of everything TestL98BackOut does before its first deploy, on both IOS XE images, starting as a real run starts. The
// guard stops the cell where it would deploy, so no docker and no sudo are touched: the back-out is derived, the note's facts are
// its own, and the level-1 password is a run secret.
func TestL98BackOutDryRunBeforeTheFirstDeploy(t *testing.T) {
	for _, sel := range []string{"iosxe", "iosxe1718"} {
		t.Run(sel, func(t *testing.T) {
			tmp := l98DryRoot(t)
			t.Setenv("TMPDIR", t.TempDir())
			oldRoot, oldYAML, oldInit := root, labYAML, l98GlobalInit
			root, labYAML = "", ""
			t.Cleanup(func() { root, labYAML, l98GlobalInit = oldRoot, oldYAML, oldInit })
			l98GlobalInit = func() error {
				root = tmp
				raw, err := os.ReadFile(filepath.Join(root, "tests", "lab", "port49d-lab.yaml"))
				labYAML = string(raw)
				return err
			}
			rows, _, err := selectPlatforms(sel)
			if err != nil || len(rows) != 1 {
				t.Fatalf("%s: %v %v", sel, rows, err)
			}
			rows[0].image = "port49-test/no-such-image:none" // if the guard fails, the deploy stops by itself
			v, e, l := l98Prepare(t, rows[0])
			v.guard = func() error { return os.ErrPermission }
			v.backOutBegin()
			v.cellXB()
			if v.halted != "lab_guard" || l.deployed {
				t.Errorf("halted %q, deployed %v", v.halted, l.deployed)
			}
			if len(v.xbStops) != 8 {
				t.Errorf("the back-out has %d stops", len(v.xbStops))
			}
			if err := v.writeConfig(); err != nil {
				t.Fatalf("config: %v", err)
			}
			if v.lvl1pw == "" || strings.Contains(v.n.mask("password "+v.lvl1pw), v.lvl1pw) {
				t.Error("the level-1 password is empty or not masked")
			}
			note := strings.Replace(l98Notes[sel], "L98-", "L98-backout-", 1)
			if note == l98Notes[sel] || !strings.HasPrefix(note, "L98-backout-") {
				t.Errorf("the note would be %q", note)
			}
			var own, stopPass bool
			for _, f := range e.n.facts {
				own = own || strings.HasPrefix(f, "This note measures one thing, cell XB")
				stopPass = stopPass || strings.Contains(f, "Cell S pastes the new order") || strings.HasPrefix(f, "Expected before the run.")
			}
			if !own || stopPass {
				t.Errorf("the note's facts: own %v, the stop pass's text in it %v", own, stopPass)
			}
			l.removeStaged()
		})
	}
}
