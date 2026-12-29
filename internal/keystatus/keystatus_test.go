package keystatus

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/platform"
)

var t0 = time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)

func validated(at time.Time, device string, version int) decision.Record {
	return decision.Record{TS: at, Event: decision.EventAuthorizeCommand,
		Device: &decision.Device{Name: device, Platform: "arista_eos", KeyRef: "prod_key", KeyVersion: version}}
}

func unvalidated(at time.Time, source, diag string, version int) decision.Record {
	return decision.Record{TS: at, Event: decision.EventUnvalidated,
		Unvalidated: &decision.Unvalidated{Source: source, Diagnosis: diag, KeyRef: "prod_key", Version: version}}
}

// Spec §10, "Phase-out has to be observable": devices per version, the ones
// still on an old version named, and every unvalidated source bucketed.
func TestInferNamesTheDevicesARotationStallsOn(t *testing.T) {
	recs := []decision.Record{
		validated(t0.Add(-time.Hour), "leaf-19", 3), validated(t0.Add(-12*time.Minute), "leaf-19", 2),
		validated(t0.Add(-5*time.Minute), "leaf-01", 3),
		unvalidated(t0.Add(-30*time.Second), "10.20.4.9", "matches_retired", 1),
		unvalidated(t0.Add(-40*time.Second), "10.20.4.9", "matches_retired", 1),
		unvalidated(t0.Add(-2*time.Second), "203.0.113.7", "not_tacacs", 0),
		{TS: t0, Event: decision.EventUnvalidated, Unvalidated: &decision.Unvalidated{Source: "10.20.0.8",
			Diagnosis: "device_quarantined"}},
	}
	devices := []Device{
		{Name: "leaf-01", KeyRef: "prod_key", Addresses: []netip.Addr{netip.MustParseAddr("10.20.0.7")}},
		{Name: "leaf-19", KeyRef: "prod_key", Addresses: []netip.Addr{netip.MustParseAddr("10.20.4.9")}},
		{Name: "spine-02", KeyRef: "prod_key", Addresses: []netip.Addr{netip.MustParseAddr("10.20.7.3")}},
	}
	keys := []Key{{Ref: "prod_key", Versions: []Version{{Number: 3, State: "current"},
		{Number: 2, State: "accept", RetireAt: time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC)},
		{Number: 1, State: "retired"}}}}
	rep := Infer(recs, devices, keys, Options{Now: t0})
	if len(rep.Rows) != 3 || rep.Rows[0].Version != 3 || strings.Join(rep.Rows[0].Devices, ",") != "leaf-01" ||
		strings.Join(rep.Rows[1].Devices, ",") != "leaf-19" || len(rep.Rows[2].Devices) != 0 {
		t.Fatalf("rows: %+v", rep.Rows)
	}
	if len(rep.Unseen) != 1 || rep.Unseen[0].Name != "spine-02" {
		t.Fatalf("unseen: %+v", rep.Unseen)
	}
	if len(rep.Sources) != 2 || rep.Sources[0].Source != "203.0.113.7" || rep.Sources[1].Device != "leaf-19" ||
		rep.Sources[1].Attempts != 2 {
		t.Fatalf("sources (a quarantine is not a key matter): %+v", rep.Sources)
	}
	var out bytes.Buffer
	rep.Write(&out, t0)
	for _, want := range []string{"⚠ rotation not finished: leaf-19 (retire_after 2026-10-01)", "12m ago",
		"never seen in the log: spine-02", "matches retired v1", "not TACACS+ (header invalid)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
	if rep := Infer(recs, devices, keys, Options{Now: t0, From: t0.Add(-10 * time.Minute)}); len(rep.Rows[1].Devices) != 0 {
		t.Fatalf("--since kept an older record: %+v", rep.Rows[1])
	}
}

// A device whose name the log hides a part of is the inventory's device, in a log written before it did too.
func TestADeviceWhoseNameIsHiddenIsSeen(t *testing.T) {
	const name = "leaf 1 password Hunter2"
	for logged, shown := range map[string]string{platform.HideSecrets(name): name, name: name} {
		rep := Infer([]decision.Record{validated(t0, logged, 2)},
			[]Device{{Name: name, KeyRef: "prod_key"}, {Name: "leaf 2 password Hunter3 x", KeyRef: "prod_key"}},
			[]Key{{Ref: "prod_key", Versions: []Version{{Number: 2, State: "current"}}}}, Options{Now: t0})
		if len(rep.Unseen) != 1 || rep.Unseen[0].Name != "leaf 2 password Hunter3 x" {
			t.Errorf("unseen: %+v", rep.Unseen)
		}
		if got := strings.Join(rep.Rows[0].Devices, ","); got != shown {
			t.Errorf("the version's devices: %s", got)
		}
	}
}

// Two devices whose names hide to the same text are two: while one of them may still use an old key, its version is
// never shown as unused, since the operator then retires it and locks the device out.
func TestTwoDevicesThatHideAlikeNeverFreeAKey(t *testing.T) {
	const one, two = "Key West 1", "Key West 2"
	hidden := platform.HideSecrets(one)
	devices := []Device{{Name: one, KeyRef: "prod_key", Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.1")}},
		{Name: two, KeyRef: "prod_key", Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.2")}}}
	keys := []Key{{Ref: "prod_key", Versions: []Version{{Number: 2, State: "current"}, {Number: 1, State: "accept"}}}}
	at := func(ago time.Duration, name, nas string, version int) decision.Record {
		r := validated(t0.Add(-ago), name, version)
		r.Device.Address = nas
		return r
	}
	const unclear = "cannot be told apart in the log: Key West 1 or Key West 2"
	for _, c := range []struct {
		what     string
		recs     []decision.Record
		old, new string // each version's devices
		says     []string
		not      []string
	}{
		{"names whole, as every log so far", []decision.Record{at(time.Hour, one, "", 1), at(time.Minute, two, "", 2)},
			one, two, []string{"rotation not finished: Key West 1"}, []string{"never seen", "told apart"}},
		{"names hidden, with addresses", []decision.Record{at(time.Hour, hidden, "10.0.0.1", 1), at(time.Minute, hidden, "10.0.0.2", 2)},
			one, two, []string{"rotation not finished: Key West 1"}, []string{"never seen", "told apart"}},
		{"names hidden, from addresses of neither", []decision.Record{at(time.Hour, hidden, "10.9.0.1", 1),
			at(time.Minute, hidden, "10.9.0.1", 2)}, "Key West 1 or Key West 2", "Key West 1 or Key West 2",
			[]string{"rotation not finished: Key West 1 or Key West 2", unclear}, []string{"never seen"}},
		{"each logged in once since, as the report asks, its name hidden", []decision.Record{at(time.Hour, hidden, "10.9.0.1", 1),
			at(time.Minute, hidden, "10.0.0.1", 2), at(time.Second, hidden, "10.0.0.2", 2)}, "", one + "," + two, nil,
			[]string{"rotation not finished", "told apart", "never seen", "renamed"}},
		{"a whole name, then hidden ones", []decision.Record{at(time.Hour, one, "", 1), at(time.Minute, hidden, "", 2)},
			one, "Key West 1 or Key West 2", []string{"rotation not finished: Key West 1", unclear}, []string{"never seen"}},
		{"only one known to have moved on since", []decision.Record{at(time.Hour, hidden, "", 1), at(time.Minute, two, "", 2)},
			"Key West 1 or Key West 2", two, []string{"rotation not finished: Key West 1 or Key West 2", unclear}, []string{"never seen"}},
		{"both known to have moved on since", []decision.Record{at(time.Hour, hidden, "", 1),
			at(time.Minute, two, "", 2), at(time.Second, one, "", 2)}, "", one + "," + two, nil,
			[]string{"rotation not finished", "told apart", "never seen"}},
	} {
		for _, recs := range [][]decision.Record{c.recs, reversed(c.recs)} {
			rep := Infer(recs, devices, keys, Options{Now: t0})
			if old, cur := strings.Join(rep.Rows[1].Devices, ","), strings.Join(rep.Rows[0].Devices, ","); old != c.old || cur != c.new {
				t.Errorf("%s: version 1 is used by %q and version 2 by %q, want %q and %q", c.what, old, cur, c.old, c.new)
			}
			var out bytes.Buffer
			rep.Write(&out, t0)
			for _, s := range c.says {
				if !strings.Contains(out.String(), s) {
					t.Errorf("%s: no %q in\n%s", c.what, s, out.String())
				}
			}
			for _, s := range c.not {
				if strings.Contains(out.String(), s) {
					t.Errorf("%s: %q in\n%s", c.what, s, out.String())
				}
			}
		}
	}
}

func reversed(recs []decision.Record) []decision.Record {
	recs = slices.Clone(recs)
	slices.Reverse(recs)
	return recs
}

// One device has the hidden name, and the record is from an address the inventory does not give it: it may be a device
// removed since, so a newer version there does not free the old one.
func TestARecordFromAnotherAddressNeverFreesAKey(t *testing.T) {
	const name = "Key West 1"
	hidden := platform.HideSecrets(name)
	devices := []Device{{Name: name, KeyRef: "prod_key", Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}}
	keys := []Key{{Ref: "prod_key", Versions: []Version{{Number: 2, State: "current"}, {Number: 1, State: "accept"}}}}
	old, newer := validated(t0.Add(-time.Hour), hidden, 1), validated(t0.Add(-time.Minute), hidden, 2)
	old.Device.Address, newer.Device.Address = "10.0.0.1", "10.9.9.9"
	rep := Infer([]decision.Record{old, newer}, devices, keys, Options{Now: t0})
	var out bytes.Buffer
	rep.Write(&out, t0)
	if got := strings.Join(rep.Rows[1].Devices, ","); got != name || len(rep.Unseen) != 0 ||
		!strings.Contains(out.String(), "from an address that is not theirs in the inventory: Key West 1") {
		t.Errorf("version 1 is used by %q:\n%s", got, out.String())
	}
	// Renumbered: the old address's record is from before the device's own.
	old.Device.Address, newer.Device.Address = "10.9.9.9", "10.0.0.1"
	rep = Infer([]decision.Record{old, newer}, devices, keys, Options{Now: t0})
	if len(rep.Rows[1].Devices) != 0 || len(rep.Unclear) != 0 {
		t.Errorf("renumbered: %+v", rep)
	}
}

// A device renamed since the log was written is there under its old name, which the log hides a part of. Its old key
// stays in use until the device is seen on a newer one under its new name, whatever another device that had a name
// like it does (#129).
func TestARenamedDeviceKeepsItsOldKeyInUse(t *testing.T) {
	hidden := platform.HideSecrets("Key West 1")
	dev := func(name, addr string) Device {
		return Device{Name: name, KeyRef: "prod_key", Addresses: []netip.Addr{netip.MustParseAddr(addr)}}
	}
	keys := []Key{{Ref: "prod_key", Versions: []Version{{Number: 2, State: "current"}, {Number: 1, State: "accept"}}}}
	at := func(ago time.Duration, name, nas string, version int) decision.Record {
		r := validated(t0.Add(-ago), name, version)
		r.Device.Address = nas
		return r
	}
	// leaf-7 was "Key West 1" when it last used version 1.
	old := at(time.Hour, hidden, "10.0.0.1", 1)
	leaf7, west2, leaf8 := dev("leaf-7", "10.0.0.1"), dev("Key West 2", "10.0.0.2"), dev("leaf-8", "10.0.0.2")
	renamed := decision.Record{TS: t0.Add(-30 * time.Minute), Event: decision.EventInventoryChange,
		Device: &decision.Device{Name: "leaf-7"}, Change: &decision.Change{Kind: "device_added"}}
	for _, c := range []struct {
		what    string
		devices []Device
		recs    []decision.Record
		old     string // version 1's devices
		unseen  string
		says    string
	}{
		{"another device still has a name like it, and moved on", []Device{leaf7, west2},
			[]decision.Record{old, at(time.Minute, hidden, "10.0.0.2", 2)}, "Key West 2 or leaf-7", "",
			"cannot be told apart in the log: Key West 2 or leaf-7"},
		{"the rename is in the log", []Device{leaf7, west2},
			[]decision.Record{old, renamed, at(time.Minute, hidden, "10.0.0.2", 2)}, "Key West 2 or leaf-7", "",
			"cannot be told apart in the log: Key West 2 or leaf-7"},
		{"both were renamed, and the other moved on", []Device{leaf7, leaf8},
			[]decision.Record{old, at(time.Minute, hidden, "10.0.0.2", 2)}, "leaf-7", "",
			"logged from its address under another name: leaf-7"},
		{"seen since on the new key", []Device{leaf7, west2},
			[]decision.Record{old, at(time.Minute, hidden, "10.0.0.2", 2), at(time.Second, "leaf-7", "10.0.0.1", 2)}, "", "", ""},
		{"seen since on the old key", []Device{leaf7, west2},
			[]decision.Record{old, at(time.Minute, hidden, "10.0.0.2", 2), at(time.Second, "leaf-7", "10.0.0.1", 1)}, "leaf-7", "", ""},
		// Renamed and renumbered: nothing in the record is any device's.
		{"no device has the name or the address", []Device{dev("leaf-7", "10.1.0.1"), leaf8},
			[]decision.Record{old, at(time.Minute, hidden, "10.9.9.9", 2), at(time.Second, "leaf-8", "10.0.0.2", 2)},
			hidden + " at 10.0.0.1", "leaf-7", "removed, or renamed and given a new address: " + hidden + " at 10.0.0.1"},
		{"another device still has a name like it, and no device the address", []Device{dev("leaf-7", "10.1.0.1"), west2},
			[]decision.Record{old, at(time.Minute, hidden, "10.0.0.2", 2)},
			hidden + " at 10.0.0.1", "leaf-7", "removed, or renamed and given a new address: " + hidden + " at 10.0.0.1"},
		{"another device has its address now, and moved on", []Device{dev("leaf-7", "10.1.0.1"), dev("leaf-8", "10.0.0.1")},
			[]decision.Record{old, {TS: renamed.TS, Event: renamed.Event, Change: &decision.Change{Kind: "address_moved",
				Address: "10.0.0.1"}}, at(time.Minute, "leaf-8", "10.0.0.1", 2)},
			hidden + " at 10.0.0.1", "leaf-7", "removed, or renamed and given a new address: " + hidden + " at 10.0.0.1"},
		{"no device has it, and every device has used a key since", []Device{dev("leaf-7", "10.1.0.1"), leaf8},
			[]decision.Record{old, at(time.Minute, "leaf-7", "10.1.0.1", 2), at(time.Second, "leaf-8", "10.0.0.2", 2)}, "", "", ""},
		{"an empty inventory settles nothing", nil, []decision.Record{old}, hidden + " at 10.0.0.1", "",
			"removed, or renamed and given a new address: " + hidden + " at 10.0.0.1"},
	} {
		for _, recs := range [][]decision.Record{c.recs, reversed(c.recs)} {
			rep := Infer(recs, c.devices, keys, Options{Now: t0})
			if got := strings.Join(rep.Rows[1].Devices, ","); got != c.old {
				t.Errorf("%s: version 1 is used by %q, want %q", c.what, got, c.old)
			}
			// A record no device is known to have sent holds back no version that is current.
			if got := strings.Join(rep.Rows[0].Devices, ","); strings.Contains(got, platform.Redacted) {
				t.Errorf("%s: version 2 is used by %q", c.what, got)
			}
			var unseen []string
			for _, d := range rep.Unseen {
				unseen = append(unseen, d.Name)
			}
			if got := strings.Join(unseen, ","); got != c.unseen {
				t.Errorf("%s: never seen: %q, want %q", c.what, got, c.unseen)
			}
			var out bytes.Buffer
			rep.Write(&out, t0)
			if c.says == "" && len(rep.Unclear) != 0 || !strings.Contains(out.String(), c.says) {
				t.Errorf("%s: want %q in\n%s", c.what, c.says, out.String())
			}
		}
	}
}

// A removed device whose name the log hides a part of holds its old key only while a device could be it under a new
// name: one never seen under its own, or one the inventory changed after the record and that has not logged in since.
// A device that is merely quiet is not one (#129).
func TestAQuietFleetDoesNotHoldARemovedDevicesKey(t *testing.T) {
	removed := validated(t0.Add(-time.Hour), platform.HideSecrets("Key West 1"), 1)
	removed.Device.Address = "10.9.9.9"
	keys := []Key{{Ref: "prod_key", Versions: []Version{{Number: 2, State: "current"}, {Number: 1, State: "accept"}}}}
	var devices []Device
	var before, since []decision.Record
	for i := range 2000 {
		name := fmt.Sprintf("sw-%04d", i)
		devices = append(devices, Device{Name: name, KeyRef: "prod_key",
			Addresses: []netip.Addr{netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)})}})
		before = append(before, validated(t0.Add(-2*time.Hour), name, 2))
		since = append(since, validated(t0.Add(-time.Minute), name, 2))
	}
	change := func(ago time.Duration, name string) decision.Record {
		return decision.Record{TS: t0.Add(-ago), Event: decision.EventInventoryChange, Device: &decision.Device{Name: name},
			Change: &decision.Change{Kind: "address_added", Address: "10.1.0.5"}}
	}
	// edit is a quiet fleet, and one inventory edit of kind to the devices from from up to to.
	edit := func(kind string, from, to int) []decision.Record {
		recs := slices.Clone(before)
		for _, d := range devices[from:to] {
			r := change(time.Minute, d.Name)
			r.Change = &decision.Change{Kind: kind}
			recs = append(recs, r)
		}
		return recs
	}
	for _, c := range []struct {
		what  string
		recs  []decision.Record
		login string // the devices to log in to; "" where the version is free
	}{
		{"every device logged in since", since, ""},
		{"one has not", append(slices.Clone(since[1:]), before[0]), ""},
		{"none has", before, ""},
		{"two were never seen", before[2:], "sw-0000, sw-0001"},
		{"one changed after the record, and is quiet since", append(slices.Clone(before), change(time.Minute, "sw-0005")), "sw-0005"},
		{"one changed after the record, and logged in since", append(slices.Clone(since), change(30*time.Minute, "sw-0005")), ""},
		{"one changed before the record", append(slices.Clone(before), change(90*time.Minute, "sw-0005")), ""},
		{"one changed and one was never seen", append(slices.Clone(before[1:]), change(time.Minute, "sw-0005")), "sw-0005, sw-0000"},
		{"one was added", edit("device_added", 5, 6), "sw-0005"},
		{"one was given an address of another", edit("address_moved", 5, 6), "sw-0005"},
		{"one is another platform", edit("platform_changed", 5, 6), "sw-0005"},
		// A rotation gives every device a new key_ref. No such edit says that a device has a new name or address.
		{"every key_ref changed", edit("key_ref_changed", 0, 2000), ""},
		{"every device was admitted", edit("admission_changed", 0, 2000), ""},
		{"every transport changed", edit("transport_changed", 0, 2000), ""},
		{"every device joined a scope", edit("scope_joined", 0, 2000), ""},
	} {
		rep := Infer(append(slices.Clone(c.recs), removed), devices, keys, Options{Now: t0})
		if held := len(rep.Rows[1].Devices) != 0; held != (c.login != "") {
			t.Errorf("%s: version 1 is held by %q", c.what, rep.Rows[1].Devices)
		}
		var out bytes.Buffer
		rep.Write(&out, t0)
		if says := strings.Contains(out.String(), "log in once to each of these: "+c.login+". Then"); says != (c.login != "") {
			t.Errorf("%s: want %q in\n%.2000s", c.what, c.login, out.String())
		}
	}
}

// Many records of one reason are one entry with one instruction, and a long list is cut. The devices never seen are
// named in full, since somebody has to go to each.
func TestUnclearRecordsAreGroupedAndCut(t *testing.T) {
	hidden := platform.HideSecrets("Key West 1")
	keys := []Key{{Ref: "prod_key", Versions: []Version{{Number: 2, State: "current"}, {Number: 1, State: "accept"}}}}
	var recs []decision.Record
	for i := range 50 {
		r := validated(t0.Add(-time.Hour), hidden, 1)
		r.Device.Address = fmt.Sprintf("10.9.9.%d", i)
		recs = append(recs, r)
	}
	var devices []Device
	for i := range 12 {
		devices = append(devices, Device{Name: fmt.Sprintf("sw-%02d", i), KeyRef: "prod_key"})
	}
	rep := Infer(recs, devices, keys, Options{Now: t0})
	if len(rep.Unclear) != 1 || len(rep.Unclear[0].Records) != 50 || len(rep.Unclear[0].Devices) != 12 || len(rep.Rows[1].Devices) != 50 {
		t.Fatalf("%+v", rep)
	}
	var out bytes.Buffer
	rep.Write(&out, t0)
	// --list prints devices and no records, so only a cut list of devices names it.
	for text, n := range map[string]int{hidden + " at ": 20, "--list": 1, "10.9.9.17 and 40 more\n": 2, " and 40 more": 2, "log in once to each of these: sw-00, ": 1,
		"sw-09 and 2 more (--list prints every one). Then": 1, "never seen in the log: sw-00, ": 1, "sw-10, sw-11\n": 1} {
		if got := strings.Count(out.String(), text); got != n {
			t.Errorf("%q is there %d times, want %d", text, got, n)
		}
	}
	if len(out.String()) > 3000 || t.Failed() {
		t.Errorf("%d bytes:\n%s", out.Len(), out.String())
	}
}

// A record that fits a listed device and may be another's asks for both logins at once.
func TestAnUnclearRecordAsksForEveryLoginAtOnce(t *testing.T) {
	r := validated(t0.Add(-time.Hour), platform.HideSecrets("Key West 1"), 1)
	r.Device.Address = "10.9.9.9"
	devices := []Device{{Name: "Key West 2", KeyRef: "prod_key"}, {Name: "leaf-7", KeyRef: "prod_key"}}
	var out bytes.Buffer
	Infer([]decision.Record{r}, devices, []Key{{Ref: "prod_key", Versions: []Version{{Number: 1, State: "accept"}}}},
		Options{Now: t0}).Write(&out, t0)
	if !strings.Contains(out.String(), "log in once to each of these: Key West 2, leaf-7. Then") {
		t.Errorf("%s", out.String())
	}
}

// The report says which logs to pass while an old version is there to retire, and how to settle a record it cannot place.
func TestTheReportSaysWhichLogsToPassAndHowToSettleAnUnclearRecord(t *testing.T) {
	const logs = "Pass every port49d's log, rotated files too, from before the rotation began."
	devices := []Device{{Name: "Key West 1", KeyRef: "prod_key"}, {Name: "Key West 2", KeyRef: "prod_key"}}
	current := Version{Number: 2, State: "current"}
	for _, c := range []struct {
		versions   []Version
		name       string
		logs, once bool
	}{
		{[]Version{current, {Number: 1, State: "accept"}}, "Key West 1", true, false},
		{[]Version{current, {Number: 1, State: "accept"}}, platform.HideSecrets("Key West 1"), true, true},
		{[]Version{current}, "Key West 1", false, false},
	} {
		var out bytes.Buffer
		Infer([]decision.Record{validated(t0, c.name, 2)}, devices, []Key{{Ref: "prod_key", Versions: c.versions}},
			Options{Now: t0}).Write(&out, t0)
		if got := strings.Contains(out.String(), logs); got != c.logs {
			t.Errorf("which logs to pass: said %v, want %v\n%s", got, c.logs, out.String())
		}
		if got := strings.Contains(out.String(), "log in once to each of these: Key West 1, Key West 2. Then"); got != c.once {
			t.Errorf("how to settle it: said %v, want %v\n%s", got, c.once, out.String())
		}
	}
}

// A record marked unvalidated is not evidence of a version in use, even with
// a device and key version on it: the log is file input.
func TestAnUnvalidatedRecordIsNeverAVersionInUse(t *testing.T) {
	recs := []decision.Record{{TS: t0, Event: decision.EventUnvalidated,
		Device: &decision.Device{Name: "leaf-01", KeyRef: "prod_key", KeyVersion: 1}}}
	devices := []Device{{Name: "leaf-01", KeyRef: "prod_key"}}
	keys := []Key{{Ref: "prod_key", Versions: []Version{{Number: 1, State: "retired"}}}}
	rep := Infer(recs, devices, keys, Options{Now: t0})
	if len(rep.Rows) != 1 || len(rep.Rows[0].Devices) != 0 || len(rep.Unseen) != 1 {
		t.Fatalf("%+v", rep)
	}
}
