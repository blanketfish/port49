package inventory

// A file source keeps a device's addresses in the order the file writes them, and the broker sends the first one with a token.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func limFile(t *testing.T, path string, n int, addresses func(i int) string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("devices:\n")
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "  - {name: leaf-%02d, platform: arista_eos, addresses: [%s]}\n", i, addresses(i))
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// An address added in front of the device's own, with a higher number, in a file source: the lowest address is the same, so nothing
// counts, and the first address, the one a token carries, is the new one for all 20 devices.
func TestAFileSourceGetsAnotherFirstAddress(t *testing.T) {
	rig := &holdRig{syncRig: newSyncRig(t, limPolicy, devices(1)), now: time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)}
	file := filepath.Join(rig.dir, "devices.yaml")
	limFile(t, file, 20, func(i int) string { return fmt.Sprintf("10.50.0.%d", i) })
	rig.s.Sources = []Source{FileSource{SourceName: "a", Path: file}}
	rig.s.Now = func() time.Time { return rig.now }
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v %s", res, rig.out)
	}
	rig.later(2 * time.Hour)
	limFile(t, file, 20, func(i int) string { return fmt.Sprintf("10.99.0.%d, 10.50.0.%d", i, i) })
	res := rig.sync(t)
	first := 0
	for _, d := range rig.s.Current().Inv.Devices {
		if d.Addresses[0].As4()[1] == 99 {
			first++
		}
	}
	t.Logf("a higher address written first for 20 devices: outcome=%s waits=%d; devices whose first address is the new one: %d; leaf-01 at %v",
		res.Outcome, limWaits(res), first, rig.device(t, "leaf-01").Addresses)
	if first > 3 {
		t.Errorf("%d devices of a file source got another first address with no approval", first)
	}
	// The same by order alone: the file had two addresses for each device and writes them the other way round.
	rig2 := &holdRig{syncRig: newSyncRig(t, limPolicy, devices(1)), now: time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)}
	file = filepath.Join(rig2.dir, "devices.yaml")
	limFile(t, file, 20, func(i int) string { return fmt.Sprintf("10.50.0.%d, 10.99.0.%d", i, i) })
	rig2.s.Sources = []Source{FileSource{SourceName: "a", Path: file}}
	rig2.s.Now = func() time.Time { return rig2.now }
	if res := rig2.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v %s", res, rig2.out)
	}
	rig2.later(2 * time.Hour)
	limFile(t, file, 20, func(i int) string { return fmt.Sprintf("10.99.0.%d, 10.50.0.%d", i, i) })
	res = rig2.sync(t)
	first = 0
	for _, d := range rig2.s.Current().Inv.Devices {
		if d.Addresses[0].As4()[1] == 99 {
			first++
		}
	}
	t.Logf("the two addresses of each device written the other way round: outcome=%s waits=%d; devices with another first address: %d",
		res.Outcome, limWaits(res), first)
	if first > 3 {
		t.Errorf("%d devices of a file source got another first address by the order in the file alone", first)
	}
	// The other order together with one new device, which makes the service publish.
	rig2.later(2 * time.Hour)
	limFile(t, file, 21, func(i int) string { return fmt.Sprintf("10.99.0.%d, 10.50.0.%d", i, i) })
	res = rig2.sync(t)
	first = 0
	for _, d := range rig2.s.Current().Inv.Devices {
		if d.Name != "leaf-21" && d.Addresses[0].As4()[1] == 99 {
			first++
		}
	}
	t.Logf("the other order and one new device: outcome=%s waits=%d; devices with another first address: %d", res.Outcome, limWaits(res), first)
	if first > 3 {
		t.Errorf("%d devices of a file source got another first address by the order in the file, once a new device made the service publish", first)
	}
}

// The same addresses written in another order are no change: nothing waits, nothing counts in the hour, the published first address stays,
// also when another change makes the service publish.
func TestAFileWrittenInAnotherOrderIsNoChange(t *testing.T) {
	for _, n := range []int{2, 5} {
		rig := &holdRig{syncRig: newSyncRig(t, limPolicy, devices(1)), now: time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)}
		file := filepath.Join(rig.dir, "devices.yaml")
		limFile(t, file, 20, func(i int) string { return fmt.Sprintf("10.50.0.%d, 10.99.0.%d", i, i) })
		rig.s.Sources = []Source{FileSource{SourceName: "a", Path: file}}
		rig.s.Now = func() time.Time { return rig.now }
		if res := rig.sync(t); res.Outcome != OutcomePublished {
			t.Fatalf("%+v %s", res, rig.out)
		}
		rig.later(2 * time.Hour)
		reordered := func(i int) string {
			if i <= n {
				return fmt.Sprintf("10.99.0.%d, 10.50.0.%d", i, i)
			}
			return fmt.Sprintf("10.50.0.%d, 10.99.0.%d", i, i)
		}
		limFile(t, file, 20, reordered)
		res := rig.sync(t)
		if res.Outcome != OutcomeUnchanged || limWaits(res) != 0 || len(rig.s.changes.at(rig.now).Changed) != 0 || rig.device(t, "leaf-01").Addresses[0].String() != "10.50.0.1" {
			t.Fatalf("%d written the other way round: %+v", n, res)
		}
		// Another change makes the service publish: the order that was published stays.
		limFile(t, file, 21, func(i int) string {
			if i == 21 {
				return "10.51.0.21"
			}
			return reordered(i)
		})
		res = rig.sync(t)
		if res.Outcome != OutcomePublished || limWaits(res) != 0 || rig.device(t, "leaf-01").Addresses[0].String() != "10.50.0.1" {
			t.Fatalf("%d written the other way round, and a new device: %+v", n, res)
		}
	}
}

// The first address is the lowest one, for a file as for NetBox and Nautobot: a lower address added to 20 devices waits, and a higher one
// written in front of the others changes nothing.
func TestTheFirstAddressOfAFileIsTheLowestOne(t *testing.T) {
	for _, c := range []struct {
		name  string
		edit  func(i int) string
		waits int
	}{
		{"a lower address added", func(i int) string { return fmt.Sprintf("10.49.0.%d, 10.50.0.%d", i, i) }, 20},
		{"a higher address written in front", func(i int) string { return fmt.Sprintf("10.99.0.%d, 10.50.0.%d", i, i) }, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			rig := &holdRig{syncRig: newSyncRig(t, limPolicy, devices(1)), now: time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)}
			file := filepath.Join(rig.dir, "devices.yaml")
			limFile(t, file, 20, func(i int) string { return fmt.Sprintf("10.50.0.%d", i) })
			rig.s.Sources = []Source{FileSource{SourceName: "a", Path: file}}
			rig.s.Now = func() time.Time { return rig.now }
			if res := rig.sync(t); res.Outcome != OutcomePublished {
				t.Fatalf("%+v %s", res, rig.out)
			}
			rig.later(2 * time.Hour)
			limFile(t, file, 20, c.edit)
			res := rig.sync(t)
			if limWaits(res) != c.waits {
				t.Fatalf("waits %d, want %d: %+v", limWaits(res), c.waits, res)
			}
			want := "10.50.0.1"
			if c.waits > 0 {
				if len(res.Held) == 0 {
					t.Fatal("nothing is held")
				}
				// One approval covers the list, and the next sync does not ask again.
				if _, err := rig.limApprove(res.HeldID); err != nil {
					t.Fatal(err)
				}
				want = "10.49.0.1"
				rig.later(time.Minute)
				if again := rig.sync(t); limWaits(again) != 0 {
					t.Fatalf("asked again: %d", limWaits(again))
				}
			}
			if got := rig.device(t, "leaf-01").Addresses[0].String(); got != want {
				t.Fatalf("leaf-01 is sent from %s, want %s", got, want)
			}
		})
	}
}
