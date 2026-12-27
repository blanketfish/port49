//go:build linux

package port49d

import (
	"crypto/ed25519"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
)

// compareRig is a port49d that has the devices old: after an inventory file (onFile), with the 10 % and 3 limits of a start,
// or on a list of the service that it stored.
func compareRig(t *testing.T, onFile bool, old []admission.Device) *serviceRig {
	t.Helper()
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.receive(rig.doc(t, 1, sitePolicy, 0, old...))
	rig.r.cfg.MaxRemovedPercent, rig.r.cfg.MaxConnectionChanges = 10, 3
	rig.cfg = rig.r.cfg
	if onFile {
		// Nothing from the service is in force yet: the devices are the file's.
		rig.r.inForce, rig.r.seq, rig.r.docPolicy, rig.r.latest, rig.r.latestRaw = "", 0, "", nil, nil
		rig.r.inForceAt = rig.r.inForceAt.AddDate(-1, 0, 0)
		rig.r.onFile = true
	}
	rig.out = &syncBuffer{}
	rig.now = rig.now.Add(time.Minute)
	return rig
}

func twoAddresses(name string) admission.Device {
	d := deviceAt(name, "10.0.0.1")
	d.Attributes = map[string]string{"site": "room"}
	d.Addresses = append(d.Addresses, netip.MustParseAddr("10.0.1.1"))
	return d
}

func readdressed(site string, from, to int) []admission.Device {
	ds := atSite(site, from, to)
	for i := range ds {
		ds[i].Addresses = []netip.Addr{netip.MustParseAddr(fmt.Sprintf("10.0.1.%d", from+i))}
	}
	return ds
}

// port49d inventory compare and a reload are given the same two lists, and say the same: taken or refused, and which devices
// would be quarantined. The reload is the real one, with the real limits.
func TestCompareAndTheReloadAgreeOnEveryPair(t *testing.T) {
	room := func(from, to int) []admission.Device { return atSite("room", from, to) }
	core := func(from, to int) []admission.Device { return atSite("core", from, to) }
	cat := func(parts ...[]admission.Device) []admission.Device {
		var out []admission.Device
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	for _, c := range []struct {
		name     string
		onFile   bool
		old, new []admission.Device
		ahead    bool // the new list is dated a day ahead of this clock
		refused  bool
		stops    int // devices whose login would stop
	}{
		{"the same list", true, room(1, 20), room(1, 20), false, false, 0},
		{"one of twenty is left out", true, room(1, 20), room(1, 19), false, false, 1},
		{"four of twenty are left out", true, room(1, 20), room(1, 16), false, true, 4},
		{"one of five is left out, as a small fleet loses none for free", true, room(1, 5), room(1, 4), false, true, 1},
		{"every key changes", true, room(1, 20), core(1, 20), false, true, 20},
		{"two keys change", true, room(1, 20), cat(core(1, 2), room(3, 20)), false, false, 2},
		{"two addresses change", true, room(1, 20), cat(readdressed("room", 1, 2), room(3, 20)), false, false, 2},
		{"a device loses one of two addresses", true, cat([]admission.Device{twoAddresses("sw1")}, room(2, 20)), room(1, 20), false, false, 1},
		{"the list is dated a day ahead", true, room(1, 20), room(1, 20), true, true, 0},
		{"on the service: one of twenty is left out", false, room(1, 20), room(1, 19), false, false, 1},
		{"on the service: one of five is left out", false, room(1, 5), room(1, 4), false, true, 1},
		{"on the service: the service counted the keys", false, room(1, 20), core(1, 20), false, false, 20},
		{"on the service: the list is dated a day ahead", false, room(1, 20), room(1, 20), true, true, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			rig := compareRig(t, c.onFile, c.old)
			before := rig.b.Policy.Load()
			have := compareHave{old: before, firstFile: c.onFile}
			if !c.onFile {
				p, err := readPersisted(rig.cfg.InventoryService.StateDir, []ed25519.PublicKey{rig.pub})
				if err != nil || p == nil {
					t.Fatal(p, err)
				}
				have.inForce = p
			}
			if c.ahead {
				rig.now = rig.now.Add(24 * time.Hour)
			}
			d := rig.doc(t, 2, sitePolicy, 0, c.new...)
			if c.ahead {
				rig.now = rig.now.Add(-24 * time.Hour)
			}
			now := rig.now
			j := judgeCompare(rig.r.cfg, have, []ed25519.PublicKey{rig.pub}, d.raw, now)
			rig.receive(d)
			reloadRefused := testutil.ToFloat64(rig.m.InventoryBundleRefused) == 1
			if (j.refusal != nil) != reloadRefused {
				t.Fatalf("compare says refusal=%v (%v), the reload refused=%v:\n%s", j.refusal != nil, j.refusal, reloadRefused, rig.out.String())
			}
			if reloadRefused != c.refused {
				t.Fatalf("refused=%v, the table says %v:\n%s", reloadRefused, c.refused, rig.out.String())
			}
			r := compareReport{Stops: []stopLine{}}
			cmp := &comparison{}
			if j.next != nil {
				cmp.describe(&r, before, j.next, now)
			}
			if len(r.Stops) != c.stops {
				t.Errorf("%d devices stop, want %d: %+v", len(r.Stops), c.stops, r.Stops)
			}
			if !reloadRefused {
				after := rig.b.Policy.Load()
				var q int
				for _, s := range r.Stops {
					if s.Reason == stopQuarantine {
						q++
					}
				}
				if want := quarantinedAt(after, now) - quarantinedAt(before, now); q != want {
					t.Errorf("compare quarantines %d, the reload %d", q, want)
				}
				if n := len(bundle.NewlyQuarantined(before, after, now)); n != q {
					t.Errorf("%d are newly quarantined, compare says %d", n, q)
				}
			}
		})
	}
}

// What compare read of port49d's own copy of its last run, and of the file on disk.
func TestCompareJudgesFromTheCopyOfTheLastRun(t *testing.T) {
	_, cfg := siteDaemon(t)
	five := siteFile(atSite("room", 1, 5)...)
	v := engineHash(five)
	r := &reloader{cfg: cfg, proc: procOf(cfg), live: liveOf(t, cfg), inventory: v,
		lastRun: &lastRunKeeper{cfg: cfg, inventoryRaw: []byte(five), inventoryVersion: v}}
	r.keepLastRun()
	// Somebody edited the file after the last run: port49d takes the edit only if it passes, so the copy is what is in force.
	writePolicyFile(t, cfg.InventoryFile, siteFile(atSite("room", 1, 3)...))
	c := &comparison{}
	have, side, notes, code := c.current(cfg)
	if code != 0 || len(have.old.Devices()) != 5 || !have.firstFile {
		t.Fatalf("code %d, %d devices", code, len(have.old.Devices()))
	}
	if len(notes) != 1 || !containsAll(notes[0], "on disk is not the one port49d uses", "the copy port49d uses") || !containsAll(side.Source, "last run") {
		t.Fatalf("%q %q", notes, side.Source)
	}
	// With the file as it was, there is nothing to say.
	writePolicyFile(t, cfg.InventoryFile, five)
	if _, _, notes, _ := c.current(cfg); len(notes) != 0 {
		t.Fatalf("%q", notes)
	}
	// Without the record of a last run, the file on disk is what it is compared with, and port49d is said to take the list unchecked.
	if err := removeFile(lastRunPath(cfg)); err != nil {
		t.Fatal(err)
	}
	have, _, notes, _ = c.current(cfg)
	if len(have.old.Devices()) != 5 || len(notes) != 1 || !containsAll(notes[0], "no record of a last run", "without the limits") {
		t.Fatalf("%q", notes)
	}
	_ = config.Layout
}

// A list whose sequence went back is the one case in which a reload writes in state_dir (the record that the service may have
// been restored); compare judges it the same way and writes nothing.
func TestCompareWritesNothingInStateDirForAListThatWentBack(t *testing.T) {
	rig := compareRig(t, false, atSite("room", 1, 20))
	dir := rig.cfg.InventoryService.StateDir
	before := cmpTree(t, dir)
	p, err := readPersisted(dir, []ed25519.PublicKey{rig.pub})
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	rig.now = rig.now.Add(time.Hour)
	d := rig.doc(t, 1, sitePolicy, 0, atSite("room", 1, 19)...) // sequence 1 again, another list, a later date
	j := judgeCompare(rig.r.cfg, compareHave{old: rig.b.Policy.Load(), inForce: p}, []ed25519.PublicKey{rig.pub}, d.raw, rig.now)
	if j.pub == nil {
		t.Fatalf("the list was not opened: %v", j.refusal)
	}
	if after := cmpTree(t, dir); after != before {
		t.Fatalf("compare wrote in state_dir:\n%s\n--\n%s", before, after)
	}
}
