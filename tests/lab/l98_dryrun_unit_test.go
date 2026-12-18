//go:build lab

package lab

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// l98DryRoot is a stand-in for the repository root that a real run finds: the tree's files are linked in, and the one
// directory the harness writes under root (tests/lab/logs) is the test's own. Nothing is written outside the temp dir.
func l98DryRoot(t *testing.T) string {
	t.Helper()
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
			// The inventory with the router in and out, and the config with and without the raised limit.
			for _, in := range []bool{true, false} {
				if err := v.writeInventory(in); err != nil {
					t.Errorf("inventory in=%v: %v", in, err)
				}
			}
			for _, raised := range []bool{false, true} {
				if err := v.writeConfig(raised); err != nil {
					t.Errorf("config raised=%v: %v", raised, err)
				}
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
