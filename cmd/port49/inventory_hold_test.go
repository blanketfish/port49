package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/inventory"
)

// The way through for a planned change: look at it, approve the list that was shown, or one device of it.
func TestInventorySyncShowsAndApprovesHeldChanges(t *testing.T) {
	svc := startService(t) // its limit is 0, so every change is held
	const two = "  - {name: leaf-01, platform: arista_eos, addresses: [10.0.0.1], transport: TR}\n" +
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.0.2], transport: TR}\n"
	svc.writeSource(t, strings.ReplaceAll(two, "TR", "tls"))
	svc.sync(t)
	svc.writeSource(t, strings.ReplaceAll(two, "TR", "tcp"))
	sync := func(flags ...string) (int, string) {
		t.Helper()
		return svc.runSync(t, flags...)
	}

	code, out := sync("--dry-run", "--json")
	var res inventory.Result
	if err := json.Unmarshal([]byte(out), &res); code != 1 || err != nil || len(res.HeldID) != 16 || !res.DryRun {
		t.Fatalf("exit %d, %v: %s", code, err, out)
	}
	code, out = sync("--dry-run")
	for _, want := range []string{"dry run, nothing was published", "Waiting for approval: 2 devices", "  change  leaf-01  tls → key ",
		"  change  leaf-02  tls → key ", "logins on them go on", "Right?         port49 inventory sync --approve " + res.HeldID,
		"Only one?      Add --device leaf-01."} {
		if code != 1 || !strings.Contains(out, want) {
			t.Errorf("exit %d, want %q in:\n%s", code, want, out)
		}
	}
	if seq := svc.syncer.Current().Doc.Sequence; seq != 1 {
		t.Errorf("a dry run published bundle %d", seq)
	}

	if code, out := sync("--approve", "0000000000000000"); code != 1 || !strings.Contains(out, "See what waits now: port49 inventory sync --dry-run") {
		t.Errorf("exit %d: %s", code, out)
	}
	if code, out := sync("--approve", res.HeldID, "--device", "leaf-09"); code != 1 || !strings.Contains(out, "is not on list") {
		t.Errorf("exit %d: %s", code, out)
	}
	if code, out := sync("--approve", res.HeldID, "--device", "leaf-02"); code != 0 || !strings.Contains(out, "Approved: 1 device") ||
		!strings.Contains(out, "changed  leaf-02: tls") || !strings.Contains(out, "port49 holds back every such change") {
		t.Errorf("exit %d: %s", code, out)
	}
	// The same list again: leaf-02 is done, leaf-01 is still as it was shown.
	if code, out := sync("--approve", res.HeldID); code != 0 || !strings.Contains(out, "changed  leaf-01: tls") {
		t.Errorf("exit %d: %s", code, out)
	}
	if code, out := sync("--approve", res.HeldID); code != 0 || !strings.Contains(out, "Already approved: the 2 devices on list "+res.HeldID+" are already gone") {
		t.Errorf("exit %d: %s", code, out)
	}
	if code, out := sync("--dry-run"); code != 0 || !strings.Contains(out, "nothing would change") {
		t.Errorf("exit %d: %s", code, out)
	}
}

// Two devices swap their addresses while nothing may change. Leave for one isn't enough, and the command says so and exits 1.
func TestInventorySyncNamesWhoHasAHeldAddress(t *testing.T) {
	svc := startService(t) // its limit is 0, so every change is held
	const two = "  - {name: leaf-01, platform: arista_eos, addresses: [10.0.0.A]}\n  - {name: leaf-02, platform: arista_eos, addresses: [10.0.0.B]}\n"
	svc.writeSource(t, strings.NewReplacer("0.A", "0.1", "0.B", "0.2").Replace(two))
	svc.sync(t)
	svc.writeSource(t, strings.NewReplacer("0.A", "0.2", "0.B", "0.1").Replace(two))
	sync := func(want int, flags []string, parts ...string) string {
		t.Helper()
		code, out := svc.runSync(t, flags...)
		for _, p := range parts {
			if code != want || !strings.Contains(out, p) {
				t.Errorf("exit %d, want %d and %q in:\n%s", code, want, p, out)
			}
		}
		return out
	}
	out := sync(1, []string{"--dry-run"}, "Waiting for approval: 2 devices", "  change  leaf-01  address 10.0.0.1 → 10.0.0.2",
		"\n  port49 still treats whoever connects from 10.0.0.1 as leaf-01. The inventory says it's leaf-02 now\n",
		"\n  port49 still treats whoever connects from 10.0.0.2 as leaf-02. The inventory says it's leaf-01 now\n")
	_, after, _ := strings.Cut(out, "--approve ")
	id := after[:16]
	if out := sync(1, []string{"--approve", id, "--device", "leaf-01"}, "leaf-01 stays held", "Approve it together with leaf-02"); strings.Contains(out, "nothing on this list") {
		t.Errorf("%s", out)
	}
	sync(0, []string{"--approve", id}, "Approved: 2 devices", "changed  leaf-01: address 10.0.0.1 → 10.0.0.2")
}
