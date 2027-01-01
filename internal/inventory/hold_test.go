package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/plainwords"
	"github.com/blanketfish/port49/internal/sot"
)

// holdPolicy's keys come from site, from an address range, or from a name; its scope is on site.
const holdPolicy = `
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
  - {name: rooms, match: {site: room}, on_missing: exclude}
  - {name: mixed, match: {site: room, platform: cisco_iosxe}, on_missing: exclude}
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
keys:
  room: {current: {version: 1, secret_ref: "file:/etc/port49/keys/room-v1"}}
  core: {current: {version: 1, secret_ref: "file:/etc/port49/keys/core-v1"}}
  core_and_room:
    current: {version: 1, secret_ref: "file:/etc/port49/keys/core-v1"}
    accept: [{version: 2, secret_ref: "file:/etc/port49/keys/room-v1", retire_after: "2030-01-01"}]
  net10: {current: {version: 1, secret_ref: "file:/etc/port49/keys/net10-v1"}}
  net20: {current: {version: 1, secret_ref: "file:/etc/port49/keys/net20-v1"}}
key_groups:
  - {match: {attributes: {site: room}}, key_ref: room}
  - {match: {attributes: {site: core}}, key_ref: core}
  - {match: {attributes: {site: both}}, key_ref: core_and_room}
  - {match: {cidr: 10.0.0.0/16}, key_ref: net10}
  - {match: {cidr: 10.20.0.0/16}, key_ref: net20}
`

type holdRig struct {
	*syncRig
	now time.Time
}

// newHoldRig has n devices of the site room in force, one hour after the first sync.
func newHoldRig(t *testing.T, n int) *holdRig {
	t.Helper()
	rig := &holdRig{syncRig: newSyncRig(t, holdPolicy, at("room", n)), now: time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)}
	rig.s.Now = func() time.Time { return rig.now }
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v", res)
	}
	rig.later(2 * time.Hour)
	rig.out.Reset()
	return rig
}

func at(site string, n int) admission.Inventory {
	inv := devices(n)
	for i := range inv.Devices {
		inv.Devices[i].Attributes = map[string]string{"site": site}
	}
	return inv
}

func (r *holdRig) later(d time.Duration) { r.now = r.now.Add(d) }

// restart is a new Syncer over the same state_dir and sources.
func (r *holdRig) restart(t *testing.T) {
	t.Helper()
	old := r.s
	r.s = r.syncer(old.Key)
	r.s.Now, r.s.MaxConnectionChanges = old.Now, old.MaxConnectionChanges
	if err := r.s.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (r *holdRig) set(site string, names ...string) {
	inv := admission.Inventory{Devices: slices.Clone(r.src.inv.Devices)}
	for i, d := range inv.Devices {
		if slices.Contains(names, d.Name) {
			inv.Devices[i].Attributes = map[string]string{"site": site}
		}
	}
	r.src.inv = inv
}

func (r *holdRig) device(t *testing.T, name string) admission.Device {
	t.Helper()
	for _, d := range r.s.Current().Inv.Devices {
		if d.Name == name {
			return d
		}
	}
	t.Fatalf("%s is not published", name)
	return admission.Device{}
}

// sites is each published device's site, as "name=site".
func (r *holdRig) sites() string {
	var out []string
	for _, d := range r.s.Current().Inv.Devices {
		out = append(out, d.Name+"="+d.Attributes["site"])
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// addresses is each published device's first address, as "name=address".
func (r *holdRig) addresses() string {
	var out []string
	for _, d := range r.s.Current().Inv.Devices {
		out = append(out, d.Name+"="+d.Addresses[0].String())
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func (r *holdRig) allow(t *testing.T, id string, devices ...string) Result {
	t.Helper()
	res, err := r.s.Approve(context.Background(), "user:alice@example.com", id, devices)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestThreeDevicesAnHourMayChange(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.set("core", "leaf-01", "leaf-02", "leaf-03")
	if res := rig.sync(t); len(res.Held) != 0 || !strings.HasPrefix(rig.sites(), "leaf-01=core leaf-02=core leaf-03=core leaf-04=room") {
		t.Fatalf("%+v %s", res, rig.sites())
	}
	// One a minute: the fourth is held.
	rig.later(time.Minute)
	rig.set("core", "leaf-04")
	if res := rig.sync(t); len(res.Held) != 1 || rig.device(t, "leaf-04").Attributes["site"] != "room" {
		t.Fatalf("%+v %s", res, rig.sites())
	}
}

func TestAnHourLaterThreeMoreMayChange(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.set("core", "leaf-01", "leaf-02", "leaf-03")
	rig.sync(t)
	rig.later(61 * time.Minute)
	rig.set("core", "leaf-04", "leaf-05", "leaf-06")
	if res := rig.sync(t); len(res.Held) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestOneEditOfManyDevicesHoldsThemAllAndNothingElse(t *testing.T) {
	rig := newHoldRig(t, 50)
	inv := at("core", 51) // leaf-51 is new
	inv.Devices[1].Addresses = []netip.Addr{netip.MustParseAddr("10.0.9.9")}
	inv.Devices = slices.Delete(inv.Devices, 6, 7) // leaf-07 was stolen
	rig.src.inv = inv
	res := rig.sync(t)
	if res.Outcome != OutcomePublished || len(res.Held) != 49 || res.HeldID == "" {
		t.Fatalf("%s, held %d", res.Outcome, len(res.Held))
	}
	if strings.Contains(rig.sites(), "leaf-07") || rig.device(t, "leaf-51").Attributes["site"] != "core" {
		t.Errorf("a removal or a new device waits: %s", rig.sites())
	}
	if d := rig.device(t, "leaf-02"); d.Attributes["site"] != "room" || d.Addresses[0].String() != "10.0.0.2" {
		t.Errorf("leaf-02 is %+v", d)
	}
	if n := testutil.ToFloat64(rig.s.Metrics.DevicesHeld); n != 49 {
		t.Errorf("port49_inventory_devices_held is %v", n)
	}
	out := rig.out.String()
	for _, part := range []string{"49 devices keep their old TACACS+ key, transport and address", "at most 3 devices change so in an hour", "key room → core: 49 devices (leaf-01, " +
		"leaf-02, leaf-03, leaf-04, leaf-05 and 44 more)", "the same people may log in to them", "--approve " + res.HeldID, "must keep the key groups for the old values",
		"safety.max_connection_changes"} {
		if !strings.Contains(out, part) {
			t.Errorf("want %q in:\n%s", part, out)
		}
	}
	if words := plainwords.Find(out[strings.Index(out, "49 devices keep"):]); len(words) > 0 {
		t.Errorf("says %q", words)
	}

	// Never released by the clock, and said once.
	rig.out.Reset()
	rig.later(26 * time.Hour)
	if res := rig.sync(t); len(res.Held) != 49 || strings.Contains(rig.out.String(), "would get another") {
		t.Errorf("held %d, %s", len(res.Held), rig.out)
	}
	// Its ID still works, though it was first shown more than a day ago.
	if res := rig.allow(t, res.HeldID); len(res.Held) != 0 || len(res.Allowed) != 49 || strings.Contains(rig.sites(), "room") {
		t.Errorf("held %d, allowed %d: %s", len(res.Held), len(res.Allowed), rig.sites())
	}
	if !strings.Contains(rig.out.String(), "user:alice@example.com approved change "+res.HeldID) {
		t.Errorf("%s", rig.out)
	}
	if n := testutil.ToFloat64(rig.s.Metrics.DevicesHeld); n != 0 {
		t.Errorf("port49_inventory_devices_held is %v", n)
	}
	// An approved change doesn't use up the hour.
	rig.set("room", "leaf-01", "leaf-02", "leaf-03")
	if res := rig.sync(t); len(res.Held) != 0 {
		t.Errorf("held %+v", res.Held)
	}
}

func TestAnUndoneEditEndsTheHoldAndTheRestStaysHeld(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.set("core", "leaf-01", "leaf-02", "leaf-03", "leaf-04")
	first := rig.sync(t)
	rig.set("room", "leaf-04")
	rig.later(2 * time.Hour)
	if res := rig.sync(t); len(res.Held) != 3 || res.HeldID == first.HeldID {
		t.Fatalf("three left must stay held: %+v", res.Held)
	}
	// Also after a restart, and another change is held with them.
	rig.restart(t)
	rig.set("core", "leaf-09")
	if res := rig.sync(t); len(res.Held) != 4 {
		t.Fatalf("%+v", res.Held)
	}
	rig.set("room", "leaf-01", "leaf-02", "leaf-03", "leaf-09")
	if res := rig.sync(t); len(res.Held) != 0 || res.Outcome != OutcomeUnchanged {
		t.Fatalf("%+v", res)
	}
	rig.set("core", "leaf-05")
	if res := rig.sync(t); len(res.Held) != 0 {
		t.Fatalf("the hold is over: %+v", res.Held)
	}
}

func TestTheIDStandsForTheListThatWasShown(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.set("core", "leaf-01", "leaf-02", "leaf-03", "leaf-04", "leaf-05")
	first := rig.sync(t)
	// One more edit, and one that is another change now.
	rig.set("core", "leaf-06")
	rig.set("other", "leaf-05")
	res := rig.allow(t, first.HeldID)
	if len(res.Allowed) != 4 || len(res.Held) != 2 || res.HeldID == first.HeldID {
		t.Fatalf("allowed %+v, held %+v", res.Allowed, res.Held)
	}
	if got := rig.sites(); !strings.HasPrefix(got, "leaf-01=core leaf-02=core leaf-03=core leaf-04=core leaf-05=room leaf-06=room") {
		t.Errorf("%s", got)
	}
	for _, c := range []struct {
		id      string
		devices []string
		want    error
	}{{"00000000", nil, ErrUnknownChange}, {res.HeldID, []string{"leaf-06", "leaf-01"}, ErrNotOnList}} {
		seq := rig.s.Current().Doc.Sequence
		if _, err := rig.s.Approve(context.Background(), "user:alice@example.com", c.id, c.devices); err == nil || err.Error() != c.want.Error() {
			t.Errorf("%s %v: %v", c.id, c.devices, err)
		}
		if rig.s.Current().Doc.Sequence != seq {
			t.Errorf("%s: it synced", c.id)
		}
	}
	// One urgent device out of the list.
	if res := rig.allow(t, res.HeldID, "leaf-06"); len(res.Allowed) != 1 || len(res.Held) != 1 || res.Held[0].Device != "leaf-05" {
		t.Errorf("%+v", res)
	}
}

// Edits made after the list was shown stay held, also when they are few and no sync read them before.
func TestAnEditNobodySawIsHeldWhenAllOfTheListIsAllowed(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.set("core", "leaf-01", "leaf-02", "leaf-03", "leaf-04")
	first := rig.sync(t)
	rig.set("core", "leaf-06", "leaf-07")
	res := rig.allow(t, first.HeldID)
	if len(res.Allowed) != 4 || len(res.Held) != 2 || rig.device(t, "leaf-06").Attributes["site"] != "room" {
		t.Fatalf("allowed %+v, held %+v", res.Allowed, res.Held)
	}
}

func TestTheHourSurvivesARestart(t *testing.T) {
	rig := newHoldRig(t, 10)
	for i, want := range []int{0, 0, 0, 1, 2} {
		rig.restart(t)
		rig.set("core", fmt.Sprintf("leaf-%02d", i+1))
		if res := rig.sync(t); len(res.Held) != want {
			t.Fatalf("start %d: held %+v", i, res.Held)
		}
	}
	path := filepath.Join(rig.dir, "state", changesName)
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", fi, err)
	}

	for name, body := range map[string]string{"missing": "", "broken": "{"} {
		rig := newHoldRig(t, 10)
		path := filepath.Join(rig.dir, "state", changesName)
		if body == "" {
			os.Remove(path)
		} else if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		rig.restart(t)
		rig.set("core", "leaf-01")
		if res := rig.sync(t); len(res.Held) != 1 {
			t.Errorf("%s: the hour counts as used up: %+v", name, res.Held)
		}
		if !strings.Contains(rig.out.String(), "port49 holds back every such change in the first hour without "+changesName) {
			t.Errorf("%s: %s", name, rig.out)
		}
		// After that hour it is still held, though one device is under the limit.
		rig.later(61 * time.Minute)
		if res := rig.sync(t); len(res.Held) != 1 || !strings.Contains(res.HeldSummary, "holds back such a change until someone approves or undoes it") {
			t.Errorf("%s: %q", name, res.HeldSummary)
		}
		// What comes after the hour isn't held, once the first is undone.
		rig.set("room", "leaf-01")
		rig.sync(t)
		rig.later(61 * time.Minute)
		rig.set("core", "leaf-02")
		if res := rig.sync(t); len(res.Held) != 0 {
			t.Errorf("%s: %+v", name, res.Held)
		}
	}
}

// A clock that was ahead doesn't keep the hour full until it gets there again.
func TestATimeInTheFutureIsRewrittenOnce(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.later(90 * 24 * time.Hour)
	rig.set("core", "leaf-01", "leaf-02", "leaf-03")
	rig.sync(t)
	rig.later(-90 * 24 * time.Hour)
	rig.restart(t)
	rig.sync(t)
	rig.later(61 * time.Minute)
	rig.set("core", "leaf-04")
	if res := rig.sync(t); len(res.Held) != 0 {
		t.Errorf("%+v", res.Held)
	}
}

func TestATransportChangeIsHeldAndTLSToTheSharedKeyIsFirst(t *testing.T) {
	rig := newHoldRig(t, 10)
	inv := at("room", 10)
	for _, i := range []int{0, 1, 2} {
		inv.Devices[i].Transport = admission.TransportTLS
	}
	rig.src.inv = inv
	rig.sync(t)
	rig.later(2 * time.Hour)
	inv = at("room", 10)
	inv.Devices[7].Transport = admission.TransportTLS
	inv.Devices[8].Attributes = map[string]string{"site": "core"}
	rig.src.inv = inv
	rig.out.Reset()
	res := rig.sync(t)
	if len(res.Held) != 5 || rig.device(t, "leaf-01").Transport != admission.TransportTLS || rig.device(t, "leaf-08").Transport != admission.TransportTCP {
		t.Fatalf("%+v", res.Held)
	}
	out := rig.out.String()
	tls, key, up := strings.Index(out, "from TLS to the TACACS+ key, which is less secure: 3 devices (leaf-01, leaf-02, leaf-03)"),
		strings.Index(out, "key room → core: 1 device (leaf-09)"), strings.Index(out, "from the TACACS+ key to TLS: 1 device (leaf-08)")
	if tls < 0 || key < tls || up < key {
		t.Errorf("%d %d %d in:\n%s", tls, key, up, out)
	}
	rig.out.Reset()
	rig.allow(t, res.HeldID)
	if out := rig.out.String(); !strings.Contains(out, "from TLS to the TACACS+ key, which is less secure: 3 devices") {
		t.Errorf("%s", out)
	}
}

// A key set that accepts every key of the old one by the same reference locks nobody out.
func TestAKeySetThatAcceptsTheOldKeysDoesNotCount(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.src.inv = at("both", 10)
	if res := rig.sync(t); len(res.Held) != 0 || strings.Contains(rig.sites(), "room") {
		t.Fatalf("%+v", res.Held)
	}
	rig.src.inv = at("room", 10) // the other way round loses core-v1
	if res := rig.sync(t); len(res.Held) != 10 {
		t.Fatalf("%+v", res.Held)
	}

	late := newHoldRig(t, 10)
	late.now = time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC) // after retire_after
	late.src.inv = at("both", 10)
	if res := late.sync(t); len(res.Held) != 10 {
		t.Fatalf("%+v", res.Held)
	}
}

// The held record is the old one: with the new platform it would join a scope neither record is in. A device whose platform changes
// is on the list as an entry, with its change of key.
func TestAHeldDeviceKeepsItsPlatformAndScopes(t *testing.T) {
	rig := newHoldRig(t, 10)
	inv := at("core", 10)
	for i := range inv.Devices {
		inv.Devices[i].Platform = "cisco_iosxe"
	}
	rig.src.inv = inv
	res := rig.sync(t)
	if len(res.HeldRemovals) != 10 || !res.HeldRemovals[0].Has(PlatformChanged) || res.HeldRemovals[0].Change == "" ||
		rig.device(t, "leaf-01").Platform != "arista_eos" || rig.device(t, "leaf-01").Attributes["site"] != "room" {
		t.Fatalf("%+v %+v", res.HeldRemovals, rig.device(t, "leaf-01"))
	}
	for _, c := range res.Changes {
		if c.Scope != "" {
			t.Errorf("%+v", c)
		}
	}
}

// A hold that would lock the device out is none.
func TestADeviceWhoseOldKeyGroupIsGoneIsReleased(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.src.inv = at("core", 10)
	rig.sync(t)
	rig.out.Reset()
	body := strings.Replace(holdPolicy, "  - {match: {attributes: {site: room}}, key_ref: room}\n", "", 1)
	body = strings.Replace(strings.Replace(body, "10.0.0.0/16", "10.90.0.0/16", 1), "10.20.0.0/16", "10.91.0.0/16", 1)
	if err := os.WriteFile(filepath.Join(rig.dir, "policy.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	res := rig.sync(t)
	if res.Outcome != OutcomePublished || len(res.Held) != 0 || strings.Contains(rig.sites(), "room") {
		t.Fatalf("%+v %s", res, rig.sites())
	}
	if out := rig.out.String(); !strings.Contains(out, "leaf-01 gets its new TACACS+ key, transport or address, although the change was held") ||
		!strings.Contains(out, "no key group") {
		t.Errorf("%s", out)
	}
}

// renumbered is n devices whose key comes from their address, at 10.<net>.0.x.
func renumbered(net byte, n int) admission.Inventory {
	inv := devices(n)
	for i := range inv.Devices {
		inv.Devices[i].Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, net, 0, byte(i + 1)})}
		inv.Devices[i].Attributes = map[string]string{"site": "room"} // the site stays, or the loss of an attribute that scopes name is refused
	}
	return inv
}

func TestAHeldDeviceWhoseKeyComesFromItsAddressKeepsTheAddress(t *testing.T) {
	rig := newHoldRig(t, 1)
	rig.src.inv = renumbered(0, 10)
	rig.sync(t)
	rig.later(2 * time.Hour)
	rig.src.inv = renumbered(20, 10)
	res := rig.sync(t)
	if len(res.Held) != 10 || rig.device(t, "leaf-03").Addresses[0].String() != "10.0.0.3" {
		t.Fatalf("%+v %+v", res.Held, rig.device(t, "leaf-03"))
	}
	// Within its range a device keeps the old address too.
	inv := renumbered(20, 10)
	inv.Devices[2].Addresses = []netip.Addr{netip.MustParseAddr("10.0.0.99")}
	rig.src.inv = inv
	if res := rig.sync(t); len(res.Held) != 10 || rig.device(t, "leaf-03").Addresses[0].String() != "10.0.0.3" {
		t.Fatalf("%+v %+v", res.Held, rig.device(t, "leaf-03"))
	}
}

// Each device takes the next one's address, and the last one a new one. All are held, and port49 names who has whose address. Leave
// for one isn't enough, and the answer names every device that has to go with it.
func TestARangeThatMovesUpIsHeldAsAWhole(t *testing.T) {
	rig := newHoldRig(t, 6)
	inv := devices(6)
	for i := range inv.Devices {
		inv.Devices[i].Attributes = map[string]string{"site": "room"}
		inv.Devices[i].Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 2)})}
	}
	rig.src.inv = inv
	res := rig.sync(t)
	if len(res.Held) != 6 || rig.addresses() != "leaf-01=10.0.0.1 leaf-02=10.0.0.2 leaf-03=10.0.0.3 leaf-04=10.0.0.4 leaf-05=10.0.0.5 leaf-06=10.0.0.6" {
		t.Fatalf("%+v %s", res, rig.addresses())
	}
	if len(res.Claims) != 5 || testutil.ToFloat64(rig.s.Metrics.AddressesClaimed) != 5 || strings.Count(rig.out.String(),
		"port49 still treats whoever connects from 10.0.0.2 as leaf-02. The inventory says it's leaf-01 now") != 1 {
		t.Fatalf("%+v\n%s", res.Claims, rig.out)
	}
	id := res.HeldID
	res = rig.allow(t, id, "leaf-03")
	if len(res.Allowed) != 0 || len(res.Held) != 6 || !slices.Equal(res.StillHeld, []string{"leaf-03"}) ||
		!slices.Equal(res.AllowWith, []string{"leaf-04", "leaf-05", "leaf-06"}) {
		t.Fatalf("%+v", res)
	}
	// What the answer says works, and the claims of the rest stay.
	res = rig.allow(t, id, append(res.AllowWith, "leaf-03")...)
	if len(res.Allowed) != 4 || len(res.Held) != 2 || len(res.StillHeld) != 0 || len(res.Claims) != 1 ||
		rig.addresses() != "leaf-01=10.0.0.1 leaf-02=10.0.0.2 leaf-03=10.0.0.4 leaf-04=10.0.0.5 leaf-05=10.0.0.6 leaf-06=10.0.0.7" {
		t.Fatalf("%+v %s", res, rig.addresses())
	}
	if res = rig.allow(t, id); len(res.Held) != 0 || testutil.ToFloat64(rig.s.Metrics.AddressesClaimed) != 0 {
		t.Fatalf("%+v", res)
	}
}

// A later edit of key_groups reaches a held device as any other.
func TestAPolicyEditReachesAHeldDevice(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.src.inv = at("core", 10)
	rig.sync(t)
	body := strings.Replace(holdPolicy, "{site: room}}, key_ref: room}", "{site: room}}, key_ref: core}", 1)
	if err := os.WriteFile(filepath.Join(rig.dir, "policy.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := rig.sync(t); len(res.Held) != 0 || strings.Contains(rig.sites(), "room") {
		t.Errorf("both records give one key, so nothing is held: %+v", res.Held)
	}
}

// A dry run says which tag each source reads by, from the lines the service was started with.
func TestADryRunSaysWhichTagIsInForce(t *testing.T) {
	rig := newHoldRig(t, 3)
	rig.s.FilterLines = SourceConfig{Name: "nb", Type: "netbox", TagIsDefault: true,
		Mapping: sot.Mapping{Filter: sot.Filter{Tags: []string{DefaultTag}}}}.TagLines()
	rig.src.inv = at("core", 3)
	if got := rig.s.Preview(context.Background()).Filters; len(got) != 1 || !strings.Contains(got[0], `the tag "port49" (the default`) {
		t.Errorf("%q", got)
	}
	if got := rig.sync(t).Filters; len(got) != 0 {
		t.Errorf("a sync, which is not a dry run, says it: %q", got)
	}
}

func TestADryRunChangesNothing(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.src.inv = at("core", 10)
	before := rig.s.Current()
	res := rig.s.Preview(context.Background())
	if res.Outcome != OutcomeUnchanged || !res.DryRun || len(res.Held) != 10 || res.HeldID == "" {
		t.Fatalf("%+v", res)
	}
	if rig.s.Current() != before || rig.out.Len() != 0 || len(rig.s.fetched["a"].Devices) == 0 ||
		rig.s.fetched["a"].Devices[0].Attributes["site"] != "room" || testutil.ToFloat64(rig.s.Metrics.DevicesHeld) != 0 {
		t.Errorf("a dry run left something behind: %s", rig.out)
	}
	p, err := rig.s.State.Latest(rig.pubs())
	if err != nil || p.Doc.Sequence != before.Doc.Sequence {
		t.Errorf("%v %v", p, err)
	}
	// The list it showed can be allowed, also after a restart.
	rig.restart(t)
	if got := rig.allow(t, res.HeldID); len(got.Allowed) != 10 || len(got.Held) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestOnlyTheLastListsAreKept(t *testing.T) {
	rig := newHoldRig(t, 20)
	rig.src.inv = at("core", 20)
	first := rig.s.Preview(context.Background()).HeldID
	for i := range 12 {
		rig.set("room", fmt.Sprintf("leaf-%02d", i+1))
		rig.s.Preview(context.Background())
	}
	if _, err := rig.s.Approve(context.Background(), "x", first, nil); err != ErrUnknownChange {
		t.Errorf("%v", err)
	}
	// The list held now can be allowed whatever was shown since, and however long no sync ran.
	held := rig.sync(t).HeldID
	for i := range 12 {
		rig.set("core", fmt.Sprintf("leaf-%02d", i+1))
		rig.s.Preview(context.Background())
	}
	rig.later(25 * time.Hour)
	if res := rig.allow(t, held, "leaf-20"); len(res.Allowed) != 1 {
		t.Errorf("%+v", res.Allowed)
	}
	rig.set("room", "leaf-12")
	last := rig.s.Preview(context.Background()).HeldID
	rig.later(25 * time.Hour)
	if _, err := rig.s.Approve(context.Background(), "x", last, nil); err != ErrUnknownChange {
		t.Errorf("a day later: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(rig.dir, "state", changesName))
	var st changeState
	if err != nil || json.Unmarshal(raw, &st) != nil || len(st.Shown) > maxShown {
		t.Errorf("%d lists, %v", len(st.Shown), err)
	}
}

// A file that can't be written fails the sync: a change that isn't counted isn't published.
func TestAChangeThatCannotBeCountedIsNotPublished(t *testing.T) {
	rig := newHoldRig(t, 10)
	path := filepath.Join(rig.dir, "state", changesName)
	os.Remove(path)
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	rig.set("core", "leaf-01")
	if res := rig.sync(t); res.Outcome != OutcomeFailed || rig.device(t, "leaf-01").Attributes["site"] != "room" {
		t.Errorf("%+v", res)
	}
}

func TestTheLimitIsConfigured(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.s.MaxConnectionChanges = 0
	rig.set("core", "leaf-01")
	if res := rig.sync(t); len(res.Held) != 1 {
		t.Errorf("0 holds every change: %+v", res.Held)
	}
	if !reflect.DeepEqual(rig.device(t, "leaf-01").Attributes, map[string]string{"site": "room"}) {
		t.Error("not held")
	}
}

// A held device is an ordinary record: a port49d from before holds opens the document, removals and all. These are its
// reading rules of 2026-12-18, copied so that they stay as they were.
func TestAnOlderPort49dReadsAHeldRecord(t *testing.T) {
	rig := newHoldRig(t, 10)
	inv := at("core", 10)
	inv.Devices = inv.Devices[1:] // leaf-01 was stolen
	rig.src.inv = inv
	if res := rig.sync(t); len(res.Held) != 9 {
		t.Fatalf("%+v", res)
	}
	strictly := func(raw []byte, v any) {
		t.Helper()
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			t.Fatal(err)
		}
	}
	var envelope struct {
		Document  []byte `json:"document"`
		KeyID     string `json:"key_id"`
		Signature []byte `json:"signature"`
	}
	var doc struct {
		Format       string              `json:"format"`
		Sequence     int64               `json:"sequence"`
		PublishedAt  time.Time           `json:"published_at"`
		Bundle       string              `json:"bundle"`
		PolicySHA256 string              `json:"policy_sha256"`
		PlatformSet  string              `json:"platform_set"`
		Sources      map[string][]string `json:"sources"`
		Inventory    json.RawMessage     `json:"inventory"`
	}
	var fleet struct {
		Format  string `json:"format"`
		Devices []struct {
			Name       string            `json:"name"`
			Platform   string            `json:"platform"`
			Addresses  []string          `json:"addresses"`
			Attributes map[string]string `json:"attributes"`
			KeyRef     string            `json:"key_ref"`
			Transport  string            `json:"transport"`
		} `json:"devices"`
		KeyGroups []any `json:"key_groups"`
	}
	strictly(rig.s.Current().Raw, &envelope)
	strictly(envelope.Document, &doc)
	strictly(doc.Inventory, &fleet)
	if len(fleet.Devices) != 9 || len(fleet.KeyGroups) != 0 || fleet.Format != "port49-inventory/1" {
		t.Fatalf("%+v", fleet)
	}
	for _, d := range fleet.Devices {
		if d.KeyRef != "" || d.Attributes["site"] != "room" || d.Name == "leaf-01" {
			t.Errorf("%+v", d)
		}
	}
}

// The old record and the held one are compared under the policy the service has now. An edit of the old key group gives both
// the new key, so it releases nobody.
func TestAnEditOfTheOldKeyGroupReleasesNobody(t *testing.T) {
	rig := newHoldRig(t, 10)
	rig.src.inv = at("core", 10)
	rig.sync(t)
	rig.out.Reset()
	body := strings.Replace(holdPolicy, "{site: room}}, key_ref: room}", "{site: room}}, key_ref: net20}", 1)
	if err := os.WriteFile(filepath.Join(rig.dir, "policy.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	res := rig.sync(t)
	if len(res.Held) != 10 || res.Held[0].From != "key net20" || len(res.Released) != 0 || strings.Contains(rig.sites(), "core") {
		t.Fatalf("held %+v, released %q, %s", res.Held, res.Released, rig.sites())
	}
}

// Fifty devices got another key, with leave, and were changed. Then state_dir comes back from a backup made before that. The
// service holds them on the key of that day, which port49d refuses, and says so. Nothing gets out of it until someone allows
// the list, and then they have the new key.
func TestABackupFromBeforeAnAllowedChangeHoldsTheOldKeyUntilItIsAllowed(t *testing.T) {
	rig := newHoldRig(t, 50)
	rig.s.State.MirrorDir = "" // a newer copy there would be used, and nothing would be held
	backup := t.TempDir()
	if err := os.CopyFS(backup, os.DirFS(rig.s.State.Dir)); err != nil {
		t.Fatal(err)
	}
	old := rig.s.Current().Doc
	rig.src.inv = at("core", 50)
	rig.allow(t, rig.sync(t).HeldID)
	if strings.Contains(rig.sites(), "room") {
		t.Fatal(rig.sites())
	}
	served := rig.s.Current().Doc

	if err := os.RemoveAll(rig.s.State.Dir); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(rig.s.State.Dir, os.DirFS(backup)); err != nil {
		t.Fatal(err)
	}
	rig.later(time.Hour)
	last := rig.s
	rig.s = rig.syncer(last.Key)
	rig.s.Now, rig.s.MaxConnectionChanges, rig.s.State.MirrorDir = last.Now, last.MaxConnectionChanges, ""
	if err := rig.s.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	rig.out.Reset()
	res := rig.sync(t)
	if len(res.Held) != 50 || !strings.Contains(rig.out.String(), "--approve "+res.HeldID) {
		t.Fatalf("%+v\n%s", res, rig.out)
	}
	if now := rig.s.Current().Doc; now.Sequence != old.Sequence || !now.PublishedAt.Equal(old.PublishedAt) ||
		!now.PublishedAt.Before(served.PublishedAt) {
		t.Errorf("port49d tells the restored inventory by its older date: %d %s", now.Sequence, now.PublishedAt)
	}
	// With one more edit it does publish, and the sequence is not higher than the one port49d has.
	rig.src.inv.Devices = append(slices.Clone(rig.src.inv.Devices), admission.Device{Name: "new-01", Platform: "arista_eos",
		Addresses: []netip.Addr{netip.MustParseAddr("10.0.9.9")}, Transport: admission.TransportTCP})
	res = rig.sync(t)
	if now := rig.s.Current().Doc; len(res.Held) != 50 || now.Sequence > served.Sequence {
		t.Fatalf("held %d, sequence %d after %d", len(res.Held), now.Sequence, served.Sequence)
	}
	rig.allow(t, rig.s.Preview(context.Background()).HeldID)
	if strings.Contains(rig.sites(), "room") {
		t.Fatalf("%s", rig.sites())
	}
}

// Held devices keep their old key only while the policy gives it to their old values. The service can't change that, so it says it.
func TestAPolicyThatTakesTheOldKeyOfHeldDevicesIsSaidOnce(t *testing.T) {
	room := "  - {match: {attributes: {site: room}}, key_ref: room}\n"
	for name, c := range map[string]struct{ old, new, want string }{
		"its group is gone": {room, "", "key room → net10: 10 devices"},
		"its group moved":   {room, strings.Replace(room, "key_ref: room", "key_ref: core", 1), "key room → core: 10 devices"},
	} {
		rig := newHoldRig(t, 10)
		rig.src.inv = at("core", 10)
		if res := rig.sync(t); len(res.Held) != 10 || res.KeysReplaced != "" {
			t.Fatalf("%s: %+v", name, res)
		}
		if err := os.WriteFile(filepath.Join(rig.dir, "policy.yaml"), []byte(strings.Replace(holdPolicy, c.old, c.new, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		rig.out.Reset()
		if res := rig.sync(t); !strings.Contains(res.KeysReplaced, c.want) || res.Outcome == OutcomeRefused {
			t.Errorf("%s: %q, %s", name, res.KeysReplaced, res.Outcome)
		}
		rig.sync(t)
		if n := strings.Count(rig.out.String(), "keep the old TACACS+ key any longer"); n != 1 {
			t.Errorf("%s: said %d times: %s", name, n, rig.out)
		}
	}
}
