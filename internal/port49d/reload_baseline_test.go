//go:build linux

package port49d

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/policy"
)

// baselineRig is a reload rig that keeps its baseline at a path of its own,
// and writes its inventory_change records to a buffer.
func baselineRig(t *testing.T, path string) (*reloadRig, *syncBuffer) {
	t.Helper()
	return baselineRigWith(t, minimalPolicy, path)
}

// baselineRigWith is baselineRig for the policy body.
func baselineRigWith(t *testing.T, policyBody, path string) (*reloadRig, *syncBuffer) {
	t.Helper()
	rig := newReloadRig(t, policyBody)
	var buf syncBuffer
	rig.b.Log = decision.NewJSONLines(&buf)
	rig.r.log = rig.b.Log
	rig.r.baseline = path
	return rig, &buf
}

func (rig *reloadRig) diffAtStart() {
	rig.with(func() { rig.r.diffAtStart(rig.now) })
}

// edit is an inventory no earlier edit was: its own attribute on leaf1.
func edit(n int) string {
	return strings.Replace(twoDevices, "addresses: [10.0.0.1],",
		fmt.Sprintf("addresses: [10.0.0.1], attributes: {site: s%d},", n), 1)
}

const movedAddress = `devices:
  - {name: leaf1, platform: arista_eos, addresses: [10.0.0.3], key_ref: lab_key}
  - {name: leaf2, platform: arista_eos, addresses: [10.0.0.2, 10.0.0.1], key_ref: lab_key}
`

func TestAFirstStartSaysItHasNothingToCompareAndKeepsTheBundle(t *testing.T) {
	path := filepath.Join(safeDir(t), "baseline.json")
	rig, buf := baselineRig(t, path)
	rig.writeInventory(t, twoDevices)
	rig.pollTwice()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	mark, logMark := len(rig.out.String()), len(buf.String())
	rig.diffAtStart()
	out := rig.out.String()[mark:]
	want := rig.r.procName() + ": inventory at start: no earlier bundle at " + path + "; this start is not " +
		"compared with one, and the next start is compared with this one\n"
	if out != want {
		t.Fatalf("first start said: %q, want %q", out, want)
	}
	if got := buf.String()[logMark:]; got != "" {
		t.Fatalf("a first start wrote a record: %s", got)
	}
	b, ok, err := readBaseline(path)
	if err != nil || !ok || b.Bundle != rig.b.Policy.Load().Bundle {
		t.Fatalf("kept: %+v ok=%v err=%v", b, ok, err)
	}
}

func TestAStartOntoAMovedAddressWritesTheSwapsRecords(t *testing.T) {
	path := filepath.Join(safeDir(t), "baseline.json")
	a, _ := baselineRig(t, path)
	a.writeInventory(t, twoDevices)
	a.pollTwice()
	first := a.b.Policy.Load().Bundle

	b, buf := baselineRig(t, "")
	b.writeInventory(t, movedAddress)
	b.pollTwice()
	second := b.b.Policy.Load().Bundle
	if first == second {
		t.Fatal("the two inventories are one bundle")
	}
	// B's own swap kept nothing; it starts onto A's copy.
	mark := len(buf.String())
	b.r.baseline = path
	b.diffAtStart()
	log := buf.String()[mark:]
	for _, want := range []string{`"kind":"address_moved"`, `"from":"leaf1"`, `"to":"leaf2"`,
		`"from_bundle":"` + first + `"`} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %s: %s", want, log)
		}
	}
	if got := testutil.ToFloat64(b.m.InventoryChanges.WithLabelValues("address_moved")); got != 1 {
		t.Errorf("address_moved count = %v", got)
	}
	out := b.out.String()
	if !strings.Contains(out, "inventory at start: ") || !strings.Contains(out, "3 security change(s) written as "+
		"inventory_change records") {
		t.Errorf("stderr: %s", out)
	}
	if kept, ok, err := readBaseline(path); err != nil || !ok || kept.Bundle != second {
		t.Errorf("kept: %+v ok=%v err=%v", kept, ok, err)
	}
}

func TestAStartOnTheSameBundleSaysNothing(t *testing.T) {
	path := filepath.Join(safeDir(t), "baseline.json")
	rig, buf := baselineRig(t, path)
	rig.writeInventory(t, twoDevices)
	rig.pollTwice()
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	outMark, logMark := len(rig.out.String()), len(buf.String())
	rig.diffAtStart()
	if got := rig.out.String()[outMark:]; got != "" {
		t.Errorf("said %q", got)
	}
	if got := buf.String()[logMark:]; got != "" {
		t.Errorf("wrote %q", got)
	}
	after, err := os.Stat(path)
	if err != nil || !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("the file was rewritten: %v %v", after, err)
	}
}

// What a start does with a copy it cannot trust: one line, no record, the
// start goes on, and a fresh copy replaces it.
func TestACorruptBaselineIsPassedOverAndReplaced(t *testing.T) {
	cases := map[string]struct {
		body string
		mode os.FileMode
		why  string
	}{
		"truncated": {`{"version":1,`, 0o600, ""},
		// Used, it would read every device of the fleet as added: thousands of records.
		"hollow":          {`{"version":1,"bundle":"b"}`, 0o600, "names no bundle or no device"},
		"writable by all": {`{"version":1,"bundle":"some-older-bundle","devices":[],"scopes":[]}`, 0o666, "writable by its group or others"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(safeDir(t), "baseline.json")
			rig, buf := baselineRig(t, "")
			rig.writeInventory(t, twoDevices)
			rig.pollTwice()
			if err := os.WriteFile(path, []byte(c.body), c.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, c.mode); err != nil {
				t.Fatal(err)
			}
			rig.r.baseline = path
			mark, logMark := len(rig.out.String()), len(buf.String())
			rig.diffAtStart()
			out := rig.out.String()[mark:]
			if strings.Count(out, "inventory at start: the earlier bundle at "+path+" is passed over: ") != 1 ||
				!strings.Contains(out, c.why) || strings.Count(out, "\n") != 1 {
				t.Errorf("stderr: %s", out)
			}
			if got := buf.String()[logMark:]; got != "" {
				t.Errorf("a record from a copy that was passed over: %s", got)
			}
			b, ok, err := readBaseline(path)
			if err != nil || !ok || b.Bundle != rig.b.Policy.Load().Bundle {
				t.Errorf("replaced: %+v ok=%v err=%v", b, ok, err)
			}
			if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("mode: %v %v", fi, err)
			}
		})
	}
}

func TestABaselineThatCannotBeKeptIsSaidOnce(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a 0500 directory")
	}
	dir := safeDir(t)
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	path := filepath.Join(dir, "baseline.json")
	rig, _ := baselineRig(t, path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	said := func() int { return strings.Count(rig.out.String(), "could not be kept at "+path) }
	rig.diffAtStart()
	rig.writeInventory(t, edit(1))
	rig.pollTwice()
	rig.writeInventory(t, edit(2))
	rig.pollTwice()
	if said() != 1 {
		t.Fatalf("said %d times: %s", said(), rig.out.String())
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	rig.writeInventory(t, edit(3))
	rig.pollTwice()
	if _, ok, err := readBaseline(path); !ok || err != nil {
		t.Fatalf("not kept once the directory allows it: ok=%v err=%v", ok, err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	rig.writeInventory(t, edit(4))
	rig.pollTwice()
	if said() != 2 {
		t.Fatalf("after a write succeeded, said %d times, want 2: %s", said(), rig.out.String())
	}
}

func TestASwapKeepsTheBaseline(t *testing.T) {
	path := filepath.Join(safeDir(t), "baseline.json")
	rig, _ := baselineRig(t, path)
	rig.writeInventory(t, twoDevices)
	rig.pollTwice()
	b, ok, err := readBaseline(path)
	if err != nil || !ok || b.Bundle != rig.b.Policy.Load().Bundle {
		t.Fatalf("kept: %+v ok=%v err=%v", b, ok, err)
	}
}

// A start with an empty inventory is allowed, and keeps nothing: a baseline
// naming no device would be refused by the next start as a hollow one.
func TestAnEmptyInventoryKeepsNothingAndTheNextStartHasNothingToCompare(t *testing.T) {
	path := filepath.Join(safeDir(t), "baseline.json")
	rig, buf := baselineRig(t, path)
	empty, err := bundle.Parse([]byte(minimalPolicy), admission.Inventory{}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	rig.r.live.Swap(empty)
	rig.diffAtStart()
	rig.diffAtStart()
	out := rig.out.String()
	if strings.Contains(out, "passed over") || strings.Count(out, "inventory at start: no earlier bundle at "+path) != 2 {
		t.Errorf("stderr: %s", out)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a baseline with no device was kept")
	}
	if buf.String() != "" {
		t.Errorf("records: %s", buf.String())
	}
}
