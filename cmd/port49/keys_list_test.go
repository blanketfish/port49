package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/platform"
)

// keysFleet is keysPolicy over the inventory entries in devices, and a log of recs.
func keysFleet(t *testing.T, devices string, recs ...decision.Record) (args []string) {
	t.Helper()
	dir := t.TempDir()
	var log bytes.Buffer
	sink := decision.NewJSONLines(&log)
	for _, r := range recs {
		sink.Emit(r)
	}
	for name, body := range map[string]string{"policy.yaml": keysPolicy, "inventory.yaml": "devices:\n" + devices, "log": log.String()} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return []string{"keys", "status", "--policy", filepath.Join(dir, "policy.yaml"), "--inventory",
		filepath.Join(dir, "inventory.yaml"), filepath.Join(dir, "log")}
}

func keyUse(at time.Time, name, nas string, version int) decision.Record {
	return decision.Record{TS: at, Event: decision.EventRedeem, Device: &decision.Device{Name: name, Address: nas,
		Platform: "arista_eos", KeyRef: "prod_key", KeyVersion: version}}
}

// A script logs in to 200 devices from one run of the report: no list is worked through ten names at a time. --list
// prints each device whose key version the log does not settle, and nothing else on stdout.
func TestKeysStatusListsEveryDeviceToLogInTo(t *testing.T) {
	at := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	var devices strings.Builder
	var want []string
	for i := range 200 {
		name := fmt.Sprintf("sw-%03d", i)
		want = append(want, name)
		fmt.Fprintf(&devices, "  - {name: %s, platform: arista_eos, addresses: [10.20.0.%d]}\n", name, i+1)
	}
	devices.WriteString("  - {name: on-the-old-key, platform: arista_eos, addresses: [10.21.0.1]}\n" +
		"  - {name: on-the-new-key, platform: arista_eos, addresses: [10.21.0.2]}\n")
	seen := []decision.Record{keyUse(at.Add(-2*time.Hour), "on-the-old-key", "", 2), keyUse(at.Add(-2*time.Hour), "on-the-new-key", "", 3)}
	hidden := keyUse(at.Add(-time.Hour), platform.HideSecrets("Key West 1"), "10.9.9.9", 2)

	args := keysFleet(t, devices.String(), append(seen, hidden)...)
	var out, errOut bytes.Buffer
	if code := run(args, &out, &errOut); code != 0 || errOut.Len() != 0 ||
		!strings.Contains(out.String(), "sw-009 and 190 more (--list prints every one). Then run this again") {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errOut.String())
	}
	list := func(args []string) []string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run(slices.Insert(slices.Clone(args), 2, "--list"), &out, &errOut); code != 0 || errOut.String() != oneOld {
			t.Fatalf("exit %d\n%s%s", code, out.String(), errOut.String())
		}
		return strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	}
	if got := list(args); !slices.Equal(got, want) {
		t.Errorf("%d names: %q", len(got), got)
	}
	// With no unclear record, a device never seen is still one to log in to.
	if got := list(keysFleet(t, devices.String(), seen...)); !slices.Equal(got, want) {
		t.Errorf("never seen, %d names: %q", len(got), got)
	}
	// Once each has logged in, there is none.
	for _, name := range want {
		seen = append(seen, keyUse(at, name, "", 3))
	}
	if got := list(keysFleet(t, devices.String(), append(seen, hidden)...)); !slices.Equal(got, []string{""}) {
		t.Errorf("all logged in, %d names: %q", len(got), got)
	}
	// A device seen before counts again where a later record from its address hides the name.
	renamed := keyUse(at.Add(time.Minute), platform.HideSecrets("Key West 1"), "10.20.0.1", 2)
	if got := list(keysFleet(t, devices.String(), append(seen, renamed)...)); !slices.Equal(got, want[:1]) {
		t.Errorf("one unclear, %d names: %q", len(got), got)
	}
}

const oneOld = "port49 keys status: 1 device is still on an old key version and is not in this list, because it needs the " +
	"new key first. Run this without --list to see it.\n"

// An empty list is not a finished rotation: a script that retires the key on one would lock out a device still on it.
func TestKeysStatusListSaysWhoIsStillOnAnOldKey(t *testing.T) {
	at := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	const devices = "  - {name: a, platform: arista_eos, addresses: [10.20.0.1]}\n" +
		"  - {name: b, platform: arista_eos, addresses: [10.20.0.2]}\n" +
		"  - {name: tls-7, platform: arista_eos, addresses: [10.20.0.70], transport: tls}\n" +
		"  - {name: tls-8, platform: arista_eos, addresses: [10.20.0.80], transport: tls}\n" +
		"  - {name: Key West 1, platform: arista_eos, addresses: [10.20.0.90], transport: tls}\n"
	hidden := platform.HideSecrets("Key West 1")
	for _, c := range []struct {
		what       string
		recs       []decision.Record
		list, note string
	}{
		{"none is", []decision.Record{keyUse(at, "a", "", 3), keyUse(at, "b", "", 3)}, "", ""},
		{"one is", []decision.Record{keyUse(at, "a", "", 2), keyUse(at, "b", "", 3)}, "", oneOld},
		{"two are, one on a version the policy does not name", []decision.Record{keyUse(at, "a", "", 2), keyUse(at, "b", "", 1)}, "",
			"port49 keys status: 2 devices are still on an old key version and are not in this list, because they need the new " +
				"key first. Run this without --list to see them.\n"},
		{"one is, and is in the list", []decision.Record{keyUse(at, "a", "", 2), keyUse(at, "b", "", 3),
			keyUse(at.Add(time.Minute), hidden, "10.20.0.1", 2)}, "a\n", ""},
		{"one moved to TLS", []decision.Record{keyUse(at, "a", "", 3), keyUse(at, "b", "", 3), keyUse(at, "tls-7", "", 2)}, "",
			"port49 keys status: 1 device on an old key version is set to TLS in the inventory. Check that it connects over TLS " +
				"before you retire the key.\n"},
		{"two moved to TLS", []decision.Record{keyUse(at, "a", "", 3), keyUse(at, "b", "", 3), keyUse(at, "tls-7", "", 2),
			keyUse(at, "tls-8", "", 2)}, "", "port49 keys status: 2 devices on an old key version are set to TLS in the " +
			"inventory. Check that they connect over TLS before you retire the key.\n"},
		{"one moved to TLS from the current version", []decision.Record{keyUse(at, "a", "", 3), keyUse(at, "b", "", 3),
			keyUse(at, "tls-7", "", 3)}, "", ""},
		{"one moved to TLS, its name hidden", []decision.Record{keyUse(at, "a", "", 3), keyUse(at, "b", "", 3),
			keyUse(at, hidden, "10.20.0.90", 2)}, "", "port49 keys status: 1 device on an old key version is set to TLS in the " +
			"inventory. Check that it connects over TLS before you retire the key.\n"},
		{"no device now fits, and one on TLS may have been renamed", []decision.Record{keyUse(at, "a", "", 3),
			keyUse(at, "b", "", 3), keyUse(at, "Key West 1", "", 3), keyUse(at.Add(-time.Hour), hidden, "10.20.9.9", 2)}, "",
			"port49 keys status: an old key version counts as in use by a device this list can't name. Run this without " +
				"--list to see it.\n"},
		{"one is, and one moved to TLS", []decision.Record{keyUse(at, "a", "", 2), keyUse(at, "b", "", 3),
			keyUse(at, "tls-7", "", 2)}, "", oneOld + "port49 keys status: 1 more is set to TLS in the inventory. Check that it " +
			"connects over TLS before you retire the key.\n"},
		{"one is, and two moved to TLS", []decision.Record{keyUse(at, "a", "", 2), keyUse(at, "b", "", 3),
			keyUse(at, "tls-7", "", 2), keyUse(at, "tls-8", "", 2)}, "", oneOld + "port49 keys status: 2 more are set to TLS in " +
			"the inventory. Check that they connect over TLS before you retire the key.\n"},
	} {
		var out, errOut bytes.Buffer
		if code := run(slices.Insert(keysFleet(t, devices, c.recs...), 2, "--list"), &out, &errOut); code != 0 ||
			out.String() != c.list || errOut.String() != c.note {
			t.Errorf("%s: exit %d, list %q\n%s", c.what, code, out.String(), errOut.String())
		}
	}
}

// A device that is gone is marked, so nobody looks for it, and so is one the inventory has on TLS. The
// inventory says nothing of whether it has connected over TLS yet, so the mark doesn't either.
func TestKeysStatusMarksARemovedDevice(t *testing.T) {
	at := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	args := keysFleet(t, "  - {name: leaf-01, platform: arista_eos, addresses: [10.20.0.7]}\n"+
		"  - {name: tls-7, platform: arista_eos, addresses: [10.20.0.70], transport: tls}\n",
		keyUse(at, "leaf-01", "", 2), keyUse(at, "old-switch", "", 2), keyUse(at, "tls-7", "", 2),
		keyUse(at, platform.HideSecrets("Key West 1"), "10.9.9.9", 2))
	var out, errOut bytes.Buffer
	if code := run(args, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), "rotation not finished: leaf-01, old-switch (not in the inventory), "+
			"tls-7 (set to TLS in the inventory) (retire_after ") || strings.Count(out.String(), "in the inventory)") != 2 {
		t.Errorf("exit %d\n%s%s", code, out.String(), errOut.String())
	}
}

// A login can't work on a device that port49d refuses, so the report asks for none there and says what to fix
// first. The key it used last still counts as in use.
func TestKeysStatusShowsRefusedDevicesApart(t *testing.T) {
	at := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	// keysPolicy's one key group is 10.0.0.0/8.
	const devices = "  - {name: ok-new, platform: arista_eos, addresses: [10.20.0.1]}\n" +
		"  - {name: ok-unseen, platform: arista_eos, addresses: [10.20.0.2]}\n" +
		"  - {name: bad-old, platform: arista_eos, addresses: [192.0.2.1]}\n" +
		"  - {name: bad-unseen, platform: arista_eos, addresses: [192.0.2.2]}\n" +
		"  - {name: was-tls, platform: arista_eos, addresses: [10.20.0.3], transport: tls_unconfirmed}\n" +
		"  - {name: Key West 1, platform: arista_eos, addresses: [192.0.2.9]}\n" +
		"  - {name: TLS-1, platform: arista_eos, addresses: [10.20.0.5], transport: tls}\n" +
		"  - {name: tls-1, platform: arista_eos, addresses: [10.20.0.6], transport: tls}\n"
	args := keysFleet(t, devices, keyUse(at, "ok-new", "", 3), keyUse(at, "bad-old", "", 2), keyUse(at, "was-tls", "", 2),
		keyUse(at, platform.HideSecrets("Key West 1"), "192.0.2.9", 2))
	var out, errOut bytes.Buffer
	if code := run(args, &out, &errOut); code != 0 || errOut.Len() != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	for _, want := range []string{
		"rotation not finished: Key West 1 (refused by port49d), bad-old (refused by port49d), was-tls (refused by port49d)",
		"never seen in the log: ok-unseen\n",
		"refused by port49d, so a login through port49 can't work there:\n",
		"  Key West 1, bad-old, bad-unseen (never seen in the log): matches no key group, so port49d has no TACACS+ key for it\n",
		"  was-tls: was on TLS, and nothing says tls or tcp for it now.",
		"  TLS-1, tls-1: is one of tls devices",
		"  Fix that first, then run this again. Don't retire a key that one of them may still have.\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
	out.Reset()
	const note = "port49 keys status: port49d refuses 6 devices, and they are not in this list, because a login through " +
		"port49 can't work there. They may still have an old key, so don't retire it yet. Run this without --list to see why.\n"
	if code := run(slices.Insert(slices.Clone(args), 2, "--list"), &out, &errOut); code != 0 ||
		out.String() != "ok-unseen\n" || errOut.String() != note {
		t.Errorf("exit %d, list %q\n%s", code, out.String(), errOut.String())
	}
}

// port49d closes the connection of a quarantined device before it reads anything, on either transport, so a login can't
// work there either.
func TestKeysStatusShowsAQuarantinedDeviceAsRefused(t *testing.T) {
	at := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	args := keysFleet(t, "  - {name: ok, platform: arista_eos, addresses: [10.20.0.1]}\n"+
		"  - {name: bare-unseen, addresses: [10.20.0.2]}\n  - {name: bare-old, addresses: [10.20.0.3]}\n"+
		"  - {name: bare-tls, addresses: [10.20.0.4], transport: tls}\n"+
		"  - {name: nx, platform: cisco_nxos, addresses: [10.20.0.5]}\n", keyUse(at, "bare-old", "", 2))
	// cisco_nxos defines no @loopback, so a deny of it quarantines the device.
	if err := os.WriteFile(args[3], []byte(strings.Replace(keysPolicy, "permit: [show **]", "permit: [show **], deny: [interface @loopback]", 1)),
		0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run(args, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	for _, want := range []string{"rotation not finished: bare-old (refused by port49d)", "never seen in the log: ok\n",
		"  bare-old, bare-tls, bare-unseen (never seen in the log): has no platform in the inventory\n",
		"  nx (never seen in the log): quarantined: "} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
	out.Reset()
	if code := run(slices.Insert(slices.Clone(args), 2, "--list"), &out, &errOut); code != 0 || out.String() != "ok\n" ||
		!strings.Contains(errOut.String(), "port49d refuses 4 devices") {
		t.Errorf("exit %d, list %q\n%s", code, out.String(), errOut.String())
	}
}

// A record that a refused device and another may have sent is settled by the other alone: only that one can log in.
func TestKeysStatusAsksNoLoginOfARefusedDeviceThatARecordMayBeFrom(t *testing.T) {
	at := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	hidden := keyUse(at, platform.HideSecrets("Key West 1"), "10.9.9.9", 2) // no device has this address
	for _, c := range []struct{ devices, list string }{
		{"  - {name: Key West 1, platform: arista_eos, addresses: [192.0.2.1]}\n" +
			"  - {name: Key West 2, platform: arista_eos, addresses: [10.20.0.2]}\n", "Key West 2\n"},
		{"  - {name: Key West 1, platform: arista_eos, addresses: [192.0.2.1]}\n", ""},
	} {
		args := keysFleet(t, c.devices, hidden)
		var out, errOut bytes.Buffer
		if code := run(slices.Insert(slices.Clone(args), 2, "--list"), &out, &errOut); code != 0 || out.String() != c.list ||
			!strings.Contains(errOut.String(), "port49d refuses 1 device, and it is not in this list") {
			t.Errorf("exit %d, list %q, want %q\n%s", code, out.String(), c.list, errOut.String())
		}
		out.Reset()
		run(args, &out, &errOut)
		if !strings.Contains(out.String(), "rotation not finished: ") {
			t.Errorf("the old key no longer counts as in use:\n%s", out.String())
		}
	}
}
