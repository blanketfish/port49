package main

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// The steps of the page "Move devices to another source": the new source's lines replace the old one's, a dry run of the running service shows what a
// restart would do, a new service on the same state_dir does just that, and the old lines are the way back.
func TestDevicesMoveToAnotherSourceInOneEdit(t *testing.T) {
	m := newMove(t)
	m.edit(t, "new_file", m.changed)

	// The running service still has the old file.
	said := m.sync(t, 1, "--dry-run")
	want(t, said, "it would do after a restart", "Waiting for approval: 1 device\n", "move  leaf-02", "from new_file, was in lab_file", "10.0.0.2 → 10.0.9.2",
		"device removed leaf-03", "device added leaf-21", "The ID below can't be approved before the restart")
	never(t, said, "leaf-04", "--approve")
	want(t, m.sync(t, 0), "unchanged: bundle 1 is current")

	m.restart(t)
	want(t, m.log.String(), "18 devices now come from another source", "published bundle 2 ")
	said = m.sync(t, 0)
	want(t, said, "Waiting for approval: 1 device\n", "move  leaf-02", "Not planned?   Undo it in new_file. The next sync clears it.")
	// One device waits of the twenty: that is no reason to doubt a source, and lab_file isn't there to look into.
	never(t, said, "Check in", "in lab_file.")
	want(t, m.log.String(), "Not planned? Undo it in new_file\n")
	m.approve(t, said, "moved    leaf-02", "address 10.0.0.2 → 10.0.9.2")
	want(t, m.sync(t, 0, "--dry-run"), "nothing would change, bundle 3 is current")

	// The way back.
	m.edit(t, "lab_file", m.f.source)
	want(t, m.sync(t, 1, "--dry-run"), "move  leaf-02", "device added leaf-03", "device removed leaf-21")
	m.restart(t)
	said = m.sync(t, 0)
	want(t, said, "Waiting for approval: 1 device\n", "10.0.9.2 → 10.0.0.2")
	m.approve(t, said, "moved    leaf-02")
	want(t, m.sync(t, 0, "--dry-run"), "nothing would change")
}

// With more devices missing than the limit, they all wait: in the dry run, and after the restart until someone approves.
func TestAMoveThatLacksManyDevicesRemovesNone(t *testing.T) {
	m := newMove(t)
	m.edit(t, "new_file", m.write(t, "few.yaml", "leaf-03", "leaf-04", "leaf-05"))
	for _, step := range []string{"before the restart", "after it"} {
		if step == "after it" {
			m.restart(t)
		}
		said := m.sync(t, 1, "--dry-run")
		want(t, said, "Waiting for approval: 3 devices", "remove  leaf-03", "remove  leaf-05", "3 of 20 devices of lab_file would be gone")
		want(t, said, "leaf-03  arista_eos  10.0.0.3  was in lab_file", "lab_file isn't in port49-inventory.yaml any more. To keep leaf-03, leaf-04, leaf-05, add them in new_file")
		never(t, said, "device removed", "no longer in lab_file", "Undo it in", "Check in")
	}
	want(t, m.log.String(), "Not planned? lab_file isn't in port49-inventory.yaml any more. To keep leaf-03, leaf-04, leaf-05, add them in new_file\n")

	// What the output says to do for a missing device works: it is added in the new source, and doesn't wait any more.
	if err := os.Rename(m.write(t, "fewer.yaml", "leaf-04", "leaf-05"), filepath.Join(m.f.dir, "few.yaml")); err != nil {
		t.Fatal(err)
	}
	said := m.sync(t, 0)
	want(t, said, "Waiting for approval: 2 devices", "To keep leaf-04, leaf-05, add them in new_file")
	never(t, said, "leaf-03")
	m.approve(t, said, "removed", "leaf-04", "leaf-05")
	want(t, m.sync(t, 0, "--dry-run"), "nothing would change")
}

// Why the page asks for another name: under the old one, a changed address is an edit like any other, and up to three an hour go through unasked.
func TestANewSourceUnderTheOldNameAsksAboutNoChange(t *testing.T) {
	m := newMove(t)
	m.edit(t, "lab_file", m.changed)
	said := m.sync(t, 0, "--dry-run")
	want(t, said, "it would do after a restart", "address added leaf-02: 10.0.9.2")
	never(t, said, "Waiting for approval")
}

// move is a service with 20 devices of the file source lab_file, and changed, the new source's file: leaf-02 has another address, leaf-03 is missing,
// leaf-21 is new, and the rest is the same.
type move struct {
	f       fixture
	log     *syncBuffer
	stop    func()
	source  string // the config's line about the source
	changed string
}

func newMove(t *testing.T) *move {
	t.Helper()
	m := &move{f: newFixture(t, 0o600)}
	m.f.writeSource(t, 20)
	m.source = "sync: [{name: lab_file, type: file, path: " + m.f.source + "}]"
	m.changed = m.write(t, "new.yaml", "leaf-03")
	raw, err := os.ReadFile(m.changed)
	if err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(string(raw), "[10.0.0.2]", "[10.0.9.2]", 1) + "  - {name: leaf-21, platform: arista_eos, addresses: [10.0.0.21]}\n"
	if err := os.WriteFile(m.changed, []byte(other), 0o644); err != nil {
		t.Fatal(err)
	}
	m.start(t)
	want(t, m.log.String(), "published bundle 1 ")
	return m
}

// write is a file with the first source's devices without the ones named.
func (m *move) write(t *testing.T, name string, without ...string) string {
	t.Helper()
	raw, err := os.ReadFile(m.f.source)
	if err != nil {
		t.Fatal(err)
	}
	lines := slices.DeleteFunc(strings.SplitAfter(string(raw), "\n"), func(l string) bool {
		return slices.ContainsFunc(without, func(d string) bool { return strings.Contains(l, "name: "+d+",") })
	})
	path := filepath.Join(m.f.dir, name)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// edit replaces the source in port49-inventory.yaml, as the reader does.
func (m *move) edit(t *testing.T, name, path string) {
	t.Helper()
	raw, err := os.ReadFile(m.f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	line := "sync: [{name: " + name + ", type: file, path: " + path + "}]"
	edited := strings.Replace(string(raw), m.source, line, 1)
	if edited == string(raw) {
		t.Fatalf("the config has no %q to replace", m.source)
	}
	if err := os.WriteFile(m.f.cfg, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	m.source = line
}

func (m *move) start(t *testing.T) {
	t.Helper()
	m.log = &syncBuffer{}
	m.stop = startUntilStopped(t, m.f, m.log)
	waitFor(t, m.log, "port49-inventory: sync (startup): ")
}

func (m *move) restart(t *testing.T) {
	t.Helper()
	m.stop()
	m.start(t)
}

// sync runs the command that the page has people run, and wants its exit code: 1 for a dry run while something waits.
func (m *move) sync(t *testing.T, code int, args ...string) string {
	t.Helper()
	said, got := runMain(append(append([]string{"sync"}, args...), "--config", m.f.cfg)...)
	if got != code {
		t.Fatalf("sync %v: exit %d, want %d: %s", args, got, code, said)
	}
	return said
}

// approve approves the list that said shows.
func (m *move) approve(t *testing.T, said string, words ...string) {
	t.Helper()
	id := regexp.MustCompile(`--approve ([0-9a-f]{16})`).FindStringSubmatch(said)
	if id == nil {
		t.Fatalf("no ID to approve: %s", said)
	}
	want(t, m.sync(t, 0, "--approve", id[1]), words...)
}

func want(t *testing.T, said string, words ...string) {
	t.Helper()
	for _, w := range words {
		if !strings.Contains(said, w) {
			t.Fatalf("it lacks %q: %s", w, said)
		}
	}
}

func never(t *testing.T, said string, words ...string) {
	t.Helper()
	for _, w := range words {
		if strings.Contains(said, w) {
			t.Fatalf("it has %q: %s", w, said)
		}
	}
}

// startUntilStopped runs the service until the returned function is called, so that another one can start on the same state_dir.
func startUntilStopped(t *testing.T, f fixture, out *syncBuffer) (stop func()) {
	t.Helper()
	e := stderr
	stderr = out
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, f.cfg, make(chan os.Signal, 1)) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("run: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Error("the service didn't stop")
		}
		stderr = e
	}
	t.Cleanup(stop)
	return stop
}
