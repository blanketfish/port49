//go:build linux

package port49d

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

const runKeyGroups = "key_groups:\n  - {match: {cidr: 127.0.0.0/8}, key_ref: k}\n"

// runBefore and runMoved are two inventories one apart by an address that
// leaves leaf1 for leaf2: three security changes, one of them address_moved.
const runBefore = "devices:\n" +
	"  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1]}\n" +
	"  - {name: leaf2, platform: arista_eos, addresses: [127.0.0.2]}\n" + runKeyGroups

const runMoved = "devices:\n" +
	"  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.3]}\n" +
	"  - {name: leaf2, platform: arista_eos, addresses: [127.0.0.2, 127.0.0.1]}\n" + runKeyGroups

// inventoryOf is the inventory file the daemon config at cfg names.
func inventoryOf(t *testing.T, cfg string) string {
	t.Helper()
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return regexp.MustCompile(`(?m)^inventory_file: (\S+)$`).FindStringSubmatch(string(raw))[1]
}

// spoolOf is the accounting.spool_path the daemon config at cfg names.
func spoolOf(t *testing.T, cfg string) string {
	t.Helper()
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return regexp.MustCompile(`spool_path: ([^}\s]+)`).FindStringSubmatch(string(raw))[1]
}

// The lines a start's comparison says: that it wrote records, or that it had
// nothing to compare with. A start says it is listening before it compares, so
// a test waits for these, never for the listening line alone.
const (
	saidChanged   = " since the bundle last in force ("
	saidNoEarlier = "inventory at start: no earlier bundle at "
)

// changedAtStart is how many starts said they wrote records.
func changedAtStart(out *syncBuffer) int {
	return strings.Count(out.String(), saidChanged)
}

func TestADaemonRestartOntoAMovedAddressSaysItAtStart(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	cfg, _ := etcdSplit(t)
	writePolicyFile(t, inventoryOf(t, cfg), runBefore)
	_, stop := runSplitDaemon(t, cfg, &out, 1)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	writePolicyFile(t, inventoryOf(t, cfg), runMoved)
	runSplitDaemon(t, cfg, &out, 2)
	waitCountWithin(t, &out, saidChanged, 1, 20*time.Second)
	s := out.String()
	if !strings.Contains(s, "port49d: inventory at start: bundle ") || !strings.Contains(s, "3 security change(s)") {
		t.Fatalf("stderr: %s", s)
	}
	if _, err := os.Stat(spoolOf(t, cfg) + ".baseline.json"); err != nil {
		t.Fatal(err)
	}
}

func TestTwoDaemonsEachReportAMoveAcrossTheirRestart(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	a, _ := etcdSplit(t)
	b := copyDaemon(t, a)
	inv := inventoryOf(t, a)
	writePolicyFile(t, inv, runBefore)
	_, stopA := runSplitDaemon(t, a, &out, 1)
	_, stopB := runSplitDaemon(t, b, &out, 2)
	for _, stop := range []func() error{stopA, stopB} {
		if err := stop(); err != nil {
			t.Fatal(err)
		}
	}
	writePolicyFile(t, inv, runMoved)
	_, stopA = runSplitDaemon(t, a, &out, 3)
	_, stopB = runSplitDaemon(t, b, &out, 4)
	waitCountWithin(t, &out, saidChanged, 2, 20*time.Second)
	for _, stop := range []func() error{stopA, stopB} {
		if err := stop(); err != nil {
			t.Fatal(err)
		}
	}
	// Counted once both have stopped, so a report too many is not missed.
	if got := changedAtStart(&out); got != 2 {
		t.Fatalf("%d starts reported the move, want 2: %s", got, out.String())
	}
	// One replica has no copy: it says so, and the other still reports.
	if err := os.Remove(spoolOf(t, b) + ".baseline.json"); err != nil {
		t.Fatal(err)
	}
	empty := strings.Count(out.String(), saidNoEarlier)
	writePolicyFile(t, inv, runBefore)
	_, stopA = runSplitDaemon(t, a, &out, 5)
	_, stopB = runSplitDaemon(t, b, &out, 6)
	waitCountWithin(t, &out, saidChanged, 3, 20*time.Second)
	waitCountWithin(t, &out, saidNoEarlier, empty+1, 20*time.Second)
	for _, stop := range []func() error{stopA, stopB} {
		if err := stop(); err != nil {
			t.Fatal(err)
		}
	}
	if got := changedAtStart(&out); got != 3 {
		t.Errorf("%d starts reported in all, want 3: %s", got, out.String())
	}
	if got := strings.Count(out.String(), saidNoEarlier); got != empty+1 {
		t.Errorf("%d starts had nothing to compare, want %d: %s", got, empty+1, out.String())
	}
}

// A start that waits for the store has no bundle in force: nothing is
// written and the kept copy does not move until the start completes, and
// then it reports once.
func TestARestartDuringAStoreOutageReportsOnceTheStoreAnswers(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	cfg, proxy := etcdSplit(t)
	inv := inventoryOf(t, cfg)
	writePolicyFile(t, inv, runBefore)
	_, stop := runSplitDaemon(t, cfg, &out, 1)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	path := spoolOf(t, cfg) + ".baseline.json"
	first, ok, err := readBaseline(path)
	if err != nil || !ok {
		t.Fatalf("the first start kept nothing: ok=%v err=%v", ok, err)
	}
	writePolicyFile(t, inv, runMoved)
	proxy.Hang(true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfg) }()
	stopped := false
	stop = func() error {
		if stopped {
			return nil
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(15 * time.Second):
			return errDidNotStop
		}
	}
	t.Cleanup(func() {
		if err := stop(); errors.Is(err, errDidNotStop) {
			t.Error(err)
		}
	})
	waitCountWithin(t, &out, "not answering", 1, 20*time.Second)
	if got := changedAtStart(&out); got != 0 {
		t.Fatalf("a start with no store reported: %s", out.String())
	}
	if kept, _, err := readBaseline(path); err != nil || kept.Bundle != first.Bundle {
		t.Fatalf("the kept copy moved while the store was away: %+v %v", kept, err)
	}
	proxy.Hang(false)
	waitCountWithin(t, &out, "port49d: listening on ", 2, 60*time.Second)
	waitCountWithin(t, &out, saidChanged, 1, 20*time.Second)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if got := changedAtStart(&out); got != 1 {
		t.Fatalf("reported %d times once the store answered, want 1: %s", got, out.String())
	}
}

func TestABrokerRestartOntoAMovedAddressSaysItAtStart(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	f := splitFleet(t)
	writePolicyFile(t, f.inventory, runBefore)
	f.judged(t)
	// The broker compares its inventory after it says it is listening, so each
	// start is waited on by the comparison's own line.
	_, stop := startBroker(t, f.broker, &out, 1)
	waitCountWithin(t, &out, "port49-broker: "+saidNoEarlier, 1, 20*time.Second)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	writePolicyFile(t, f.inventory, runMoved)
	f.judged(t)
	startBroker(t, f.broker, &out, 2)
	waitCountWithin(t, &out, "port49-broker: inventory at start: bundle ", 1, 20*time.Second)
	s := out.String()
	if !strings.Contains(s, "port49-broker: inventory at start: bundle ") || !strings.Contains(s, "3 security change(s)") {
		t.Fatalf("stderr: %s", s)
	}
	if _, err := os.Stat(f.stateDir(t) + "/baseline.json"); err != nil {
		t.Fatal(err)
	}
}
