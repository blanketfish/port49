package bundle

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
)

// A policy with a security_log scope, for the diff's security changes.
const withScopes = `
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
  - {name: campus, match: {site: campus}, security_log: true}
  - {name: dc, match: {site: dc1}}
roles: [{name: r, privilege: readonly, permit: [show **]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}, {subject: s, scope: campus, roles: [r]}, {subject: s, scope: dc, roles: [r]}]
key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: prod_key}]
`

func mustBundle(t *testing.T, devices ...admission.Device) *policy.Policy {
	t.Helper()
	p, err := Parse([]byte(withScopes), admission.Inventory{Devices: devices}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDiffSaysWhatChangedAndWhichChangesAreSecurity(t *testing.T) {
	old := mustBundle(t,
		dev("leaf-01", "10.0.1.1", map[string]string{"site": "dc1"}),
		dev("leaf-02", "10.0.1.2", map[string]string{"site": "dc1"}),
		dev("gone", "10.0.1.3", nil))
	new := mustBundle(t,
		dev("leaf-01", "10.0.1.1 10.66.0.1", map[string]string{"site": "campus"}),
		dev("leaf-02", "10.0.1.2", map[string]string{"site": "dc1"}),
		dev("fresh", "192.0.2.7", nil))
	rep := Diff(old, new, time.Now())
	if rep.Added != 1 || rep.Removed != 1 || rep.Changed != 1 {
		t.Fatalf("counts: %+v", rep)
	}
	want := map[string]bool{
		"device_added fresh": false, "device_removed gone": false, "attributes_changed leaf-01": false,
		"address_added leaf-01 10.66.0.1 security": false, "scope_joined leaf-01 campus security": false,
		"scope_left leaf-01 dc": false,
	}
	for _, c := range rep.Changes {
		key := c.Kind + " " + c.Device
		if c.Address != "" {
			key += " " + c.Address
		}
		if c.Scope != "" {
			key += " " + c.Scope
		}
		if c.Security {
			key += " security"
		}
		if _, ok := want[key]; ok {
			want[key] = true
		}
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("missing %q in %+v", k, rep.Changes)
		}
	}
	if len(rep.Security()) != 2 {
		t.Fatalf("security: %+v", rep.Security())
	}
	if s := rep.Summary(); !strings.Contains(s, "+1 device(s), -1, 1 changed") || !strings.Contains(s, old.Bundle) {
		t.Fatalf("summary: %s", s)
	}
	// I5: a pin moving a device to another key, and a device becoming
	// admitted, are security changes.
	pinned := dev("leaf-02", "10.0.1.2", map[string]string{"site": "dc1"})
	pinned.KeyRef = "lab_key"
	stray := dev("stray", "192.0.2.8", nil)
	before := mustBundle(t, dev("leaf-02", "10.0.1.2", map[string]string{"site": "dc1"}), stray)
	stray.Addresses = []netip.Addr{netip.MustParseAddr("10.0.1.8")}
	after := mustBundle(t, pinned, stray)
	var kinds []string
	for _, c := range Diff(before, after, time.Now()).Security() {
		kinds = append(kinds, c.Kind+" "+c.Device)
	}
	if got := strings.Join(kinds, ","); !strings.Contains(got, "key_ref_changed leaf-02") ||
		!strings.Contains(got, "admission_changed stray") {
		t.Fatalf("security: %s", got)
	}
	// N5: a device added and admitted is a security change; one added and
	// refused is not.
	added := mustBundle(t, dev("leaf-02", "10.0.1.2", map[string]string{"site": "dc1"}), dev("stray", "192.0.2.8", nil),
		dev("newbie", "10.0.1.9", nil), dev("outsider", "192.0.2.9", nil))
	kinds = nil
	for _, c := range Diff(before, added, time.Now()).Security() {
		kinds = append(kinds, c.Kind+" "+c.Device)
	}
	if got := strings.Join(kinds, ","); !strings.Contains(got, "device_added newbie") || strings.Contains(got, "outsider") {
		t.Fatalf("security: %s", got)
	}
	// A refused entry carries no key_ref, so a flip between admitted and
	// refused is an admission_changed, not a key_ref_changed beside it
	// (Task 4 review).
	for _, c := range Diff(before, after, time.Now()).Changes {
		if c.Kind == KeyRefChanged && c.Device == "stray" {
			t.Fatalf("a flip to admitted is not a key_ref change: %+v", c)
		}
	}
	for _, c := range Diff(after, before, time.Now()).Changes {
		if c.Kind == KeyRefChanged && c.Device == "stray" {
			t.Fatalf("a flip to refused is not a key_ref change: %+v", c)
		}
	}
}

// On a policy that does not assess admission every device reads as refused
// no_key_group, which nothing acts on: an added device there is still a
// security change, never classed benign by that artifact.
func TestDiffOnAnUnassessedPolicyTreatsDevicesAsAdmitted(t *testing.T) {
	raw := []byte(strings.Replace(withScopes, "key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: prod_key}]\n", "", 1))
	parse := func(devices ...admission.Device) *policy.Policy {
		p, err := Parse(raw, admission.Inventory{Devices: devices}, policy.Env{})
		if err != nil {
			t.Fatal(err)
		}
		if p.AdmissionAssessed() {
			t.Fatal("the fixture assesses admission")
		}
		return p
	}
	rep := Diff(parse(dev("a", "10.0.3.1", nil)), parse(dev("a", "10.0.3.1", nil), dev("b", "10.0.3.2", nil)), time.Now())
	if s := rep.Security(); len(s) != 1 || s[0].Kind != DeviceAdded || s[0].To != "admitted" {
		t.Fatalf("security: %+v", s)
	}
}

// N1: a policy that refuses more than the bound of the devices admitted
// under the policy in force is refused, naming them.
func TestCheckAdmissionBoundsAPolicyThatRefusesTheFleet(t *testing.T) {
	// c is refused under the policy in force, so the bound is over a and b,
	// and admitted under the typo, so the typo does not admit nothing.
	devs := []admission.Device{dev("a", "10.0.3.1", nil), dev("b", "10.0.3.2", nil), dev("c", "11.0.3.3", nil)}
	old := mustBundle(t, devs...)
	typo, err := Parse([]byte(strings.Replace(withScopes, "cidr: 10.0.0.0/8", "cidr: 11.0.0.0/8", 1)),
		admission.Inventory{Devices: devs}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	err = CheckAdmission(old, typo, 10, time.Now())
	if err == nil || !strings.Contains(err.Error(), "refuses admission to 2 of 2 devices") || !strings.Contains(err.Error(), "a, b") {
		t.Fatalf("%v", err)
	}
	if err := CheckAdmission(old, typo, 100, time.Now()); err != nil {
		t.Fatalf("the bound off: %v", err)
	}
	if err := CheckAdmission(old, old, 10, time.Now()); err != nil {
		t.Fatalf("no change: %v", err)
	}
}

// quarantineOn is withScopes over devs with an admin role capped at operator
// on the named scopes' grants: it lands above its ceiling's level on
// arista_eos, so every device those scopes select is quarantined.
func quarantineOn(t *testing.T, devs []admission.Device, scopes ...string) *policy.Policy {
	t.Helper()
	return quarantineIn(t, withScopes, devs, scopes...)
}

// quarantineIn is quarantineOn over policy text, a variant of withScopes.
func quarantineIn(t *testing.T, text string, devs []admission.Device, scopes ...string) *policy.Policy {
	t.Helper()
	text = strings.Replace(text, "roles: [{name: r, privilege: readonly, permit: [show **]}]",
		"roles: [{name: r, privilege: readonly, permit: [show **]}, {name: big, privilege: admin, permit: [show **]}]", 1)
	for _, sc := range scopes {
		text = strings.Replace(text, "scope: "+sc+", roles: [r]}", "scope: "+sc+", roles: [big], max_privilege: operator}", 1)
	}
	p, err := Parse([]byte(text), admission.Inventory{Devices: devs}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A policy that takes more than the bound of the devices in service out of
// service, by quarantining them, is refused, naming each, the remedy, and
// the knob's other use, as one that refuses admission is (plan 4b's
// candidate guard; spec §13 decision 34). Against a fleet that already has
// a quarantine (Review Focus 4; pre-flight M6): a release passes; the
// policy in force reloaded passes; one more of the three in service
// quarantined is 34%, the share rounded up, and refused; and a reload that
// releases one and quarantines another, leaving as many in service as
// before, passes (pre-flight M14).
func TestCheckAdmissionBoundsAPolicyThatQuarantinesTheFleet(t *testing.T) {
	now := time.Now()
	devs := []admission.Device{dev("a", "10.0.3.1", nil), dev("b", "10.0.3.2", nil),
		dev("c", "10.0.3.3", map[string]string{"site": "campus"}), dev("d", "10.0.3.4", map[string]string{"site": "dc1"})}
	good := mustBundle(t, devs...)
	all := quarantineOn(t, devs, "all_devices", "campus", "dc")
	dc := quarantineOn(t, devs, "dc")                 // d out: a, b, c in service
	dcCampus := quarantineOn(t, devs, "dc", "campus") // c and d out: a, b in service
	campus := quarantineOn(t, devs, "campus")         // c out: a, b, d in service
	for name, c := range map[string]struct {
		p   *policy.Policy
		out string
	}{"all": {all, "a b c d"}, "dc": {dc, "d"}, "dc and campus": {dcCampus, "c d"}, "campus": {campus, "c"}} {
		var out []string
		for _, d := range devs {
			if _, q := c.p.Quarantined(d.Name, now); q {
				out = append(out, d.Name)
			}
		}
		if strings.Join(out, " ") != c.out {
			t.Fatalf("the %s fixture quarantines %v, not %s", name, out, c.out)
		}
	}
	err := CheckAdmission(good, all, 10, now)
	if err == nil || !strings.Contains(err.Error(), "takes 4 of 4 devices in service out of it") ||
		!strings.Contains(err.Error(), "it quarantines 4: a (") || !strings.Contains(err.Error(), "port49 revoke") ||
		!strings.Contains(err.Error(), "raise inventory.max_removed_percent") ||
		!strings.Contains(err.Error(), "then lower it again, since it bounds inventory syncs too") {
		t.Fatalf("the whole fleet: %v", err)
	}
	if err := CheckAdmission(good, all, 100, now); err != nil {
		t.Fatalf("the bound off: %v", err)
	}
	if err := CheckAdmission(dc, good, 10, now); err != nil {
		t.Fatalf("(a) a reload that releases the quarantine and quarantines nothing: %v", err)
	}
	if was := inServiceCount(dc, now); was != 3 {
		t.Fatalf("(b) the policy in force has %d devices in service, not 3", was)
	}
	if err := CheckAdmission(dc, dc, 10, now); err != nil || len(NewlyQuarantined(dc, dc, now)) != 0 {
		t.Fatalf("(b) the policy in force again, three of four in service: %v", err)
	}
	// At 0, which refuses one device too: at 10 one of three is let go (OverLimit).
	err = CheckAdmission(dc, dcCampus, 0, now)
	if err == nil || !strings.Contains(err.Error(), "takes 1 of 3 devices in service out of it (34%)") ||
		!strings.Contains(err.Error(), "it quarantines 1: c (") {
		t.Fatalf("(c) one more of the three in service: %v", err)
	}
	if err := CheckAdmission(campus, dc, 10, now); err != nil {
		t.Fatalf("(d) c released and d quarantined, three in service before and after: %v", err)
	}
	if got := NewlyQuarantined(good, all, now); len(got) != 4 || got[0].Device != "a" || got[0].Cause == "" {
		t.Fatalf("NewlyQuarantined: %+v", got)
	}
}

// A combined reload is judged on what its policy does: against the policy in
// force over the new inventory (base), a device the inventory moves into a
// capped scope is the inventory's, quarantined as decision 20 says, and the
// same policy text passes. A nil base, one that did not parse, counts it as
// the policy's (fail closed); and a policy that caps the scope the
// inventory moves devices into is still refused (task 10 review I1).
func TestCheckAdmissionOverJudgesThePolicysEffectAlone(t *testing.T) {
	now := time.Now()
	var before, after []admission.Device
	for i := range 10 {
		before = append(before, dev(fmt.Sprintf("d%02d", i), fmt.Sprintf("10.0.6.%d", i+1), nil))
		var attrs map[string]string
		if i < 2 {
			attrs = map[string]string{"site": "dc1"}
		}
		after = append(after, dev(fmt.Sprintf("d%02d", i), fmt.Sprintf("10.0.6.%d", i+1), attrs))
	}
	old := quarantineOn(t, before, "dc")
	base := quarantineOn(t, after, "dc")
	combined := quarantineOn(t, after, "dc")
	if n := len(NewlyQuarantined(old, combined, now)); n != 2 {
		t.Fatalf("the fixture: the inventory quarantines %d, not 2", n)
	}
	if err := Check(old, combined, 10, time.Now()); err != nil {
		t.Fatalf("the inventory's bound: %v", err)
	}
	if err := CheckAdmissionOver(old, base, combined, 10, now); err != nil {
		t.Fatalf("the same policy, the inventory's quarantine: %v", err)
	}
	if err := CheckAdmissionOver(old, nil, combined, 10, now); err == nil ||
		!strings.Contains(err.Error(), "takes 2 of 10 devices in service out of it (20%)") {
		t.Fatalf("no base counts every device: %v", err)
	}
	uncapped := mustBundle(t, before...)
	if err := CheckAdmissionOver(uncapped, mustBundle(t, after...), combined, 10, now); err == nil ||
		!strings.Contains(err.Error(), "it quarantines 2: d00 (") {
		t.Fatalf("the policy caps the scope the inventory moves devices into: %v", err)
	}
}

// The share is of one population: a device the policy in force quarantines
// is not in service, so its refusal is not counted. Two of twenty
// quarantined and then refused, and one more quarantined, is 1 of 18, and
// passes (task 10 review I2).
func TestCheckAdmissionCountsOnlyDevicesInService(t *testing.T) {
	now := time.Now()
	var devs []admission.Device
	for i := range 20 {
		addr, attrs := fmt.Sprintf("10.1.0.%d", i+1), map[string]string(nil)
		switch {
		case i < 2:
			addr, attrs = fmt.Sprintf("10.2.0.%d", i+1), map[string]string{"site": "dc1"}
		case i == 2:
			attrs = map[string]string{"site": "campus"}
		}
		devs = append(devs, dev(fmt.Sprintf("d%02d", i), addr, attrs))
	}
	old := quarantineOn(t, devs, "dc")
	narrowed := quarantineIn(t, strings.Replace(withScopes, "cidr: 10.0.0.0/8", "cidr: 10.1.0.0/16", 1), devs,
		"dc", "campus")
	if inServiceCount(old, now) != 18 || len(NewlyRefused(old, narrowed)) != 2 ||
		len(NewlyQuarantined(old, narrowed, now)) != 1 {
		t.Fatalf("the fixture: %d in service, %d refused, %d quarantined", inServiceCount(old, now),
			len(NewlyRefused(old, narrowed)), len(NewlyQuarantined(old, narrowed, now)))
	}
	if err := CheckAdmission(old, narrowed, 10, now); err != nil {
		t.Fatalf("1 of 18 in service: %v", err)
	}
	if err := CheckAdmissionOver(old, nil, narrowed, 10, now); err != nil {
		t.Fatalf("1 of 18 in service, with no base: %v", err)
	}
}

// A release never offsets a refusal, which deletes tokens a revert does not
// bring back: fifty quarantined devices released and twenty in service
// refused by a key_groups typo is refused, though more are in service after
// it than before (decision 34, amended). And the share prints rounded up, so
// 21 of 200 over a bound of 10 never reads "(10%)" (task 10 review M1, M2).
func TestCheckAdmissionNeverExemptsARefusal(t *testing.T) {
	now := time.Now()
	var devs []admission.Device
	for i := range 100 {
		addr, attrs := fmt.Sprintf("10.1.0.%d", i+1), map[string]string(nil)
		switch {
		case i < 50:
			attrs = map[string]string{"site": "dc1"}
		case i < 70:
			addr = fmt.Sprintf("10.2.0.%d", i+1)
		}
		devs = append(devs, dev(fmt.Sprintf("d%02d", i), addr, attrs))
	}
	old := quarantineOn(t, devs, "dc")
	typo, err := Parse([]byte(strings.Replace(withScopes, "cidr: 10.0.0.0/8", "cidr: 10.1.0.0/16", 1)),
		admission.Inventory{Devices: devs}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if inServiceCount(old, now) != 50 || keptInService(old, typo, now) != 80 {
		t.Fatalf("the fixture: %d in service before, %d after", inServiceCount(old, now), keptInService(old, typo, now))
	}
	if err := CheckAdmission(old, typo, 10, now); err == nil ||
		!strings.Contains(err.Error(), "refuses admission to 20 of 100 devices (20%)") {
		t.Fatalf("a release offset a refusal: %v", err)
	}

	devs = devs[:0]
	for i := range 200 {
		addr := fmt.Sprintf("10.1.%d.%d", i/200, i%200+1)
		if i < 21 {
			addr = fmt.Sprintf("10.2.0.%d", i+1)
		}
		devs = append(devs, dev(fmt.Sprintf("e%03d", i), addr, nil))
	}
	old = mustBundle(t, devs...)
	typo, err = Parse([]byte(strings.Replace(withScopes, "cidr: 10.0.0.0/8", "cidr: 10.1.0.0/16", 1)),
		admission.Inventory{Devices: devs}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckAdmission(old, typo, 10, now); err == nil ||
		!strings.Contains(err.Error(), "refuses admission to 21 of 200 devices (11%)") {
		t.Fatalf("21 of 200: %v", err)
	}
}

// Plan 6a's refusal bound is kept as it was, over the devices the policy in
// force admits, quarantined ones included: a refusal deletes the contexts a
// quarantine keeps for the device's release. Five of ten quarantined, and
// refused by a narrowed key group, is 5 of 10 admitted and refused, though
// none of the five was in service (task 10 re-review R1).
func TestCheckAdmissionBoundsTheRefusalOfQuarantinedDevices(t *testing.T) {
	now := time.Now()
	var devs []admission.Device
	for i := range 10 {
		addr, attrs := fmt.Sprintf("10.1.0.%d", i+1), map[string]string(nil)
		if i < 5 {
			addr, attrs = fmt.Sprintf("10.2.0.%d", i+1), map[string]string{"site": "dc1"}
		}
		devs = append(devs, dev(fmt.Sprintf("d%02d", i), addr, attrs))
	}
	old := quarantineOn(t, devs, "dc")
	narrowed := quarantineIn(t, strings.Replace(withScopes, "cidr: 10.0.0.0/8", "cidr: 10.1.0.0/16", 1), devs, "dc")
	if inServiceCount(old, now) != 5 || len(NewlyRefused(old, narrowed)) != 5 {
		t.Fatalf("the fixture: %d in service, %d refused", inServiceCount(old, now), len(NewlyRefused(old, narrowed)))
	}
	if err := CheckAdmission(old, narrowed, 10, now); err == nil ||
		!strings.Contains(err.Error(), "refuses admission to 5 of 10 devices (50%)") {
		t.Fatalf("five quarantined devices refused: %v", err)
	}
}

// The net exemption counts only the devices the inventory before the reload
// held: a combined policy-and-inventory reload that adds five devices and
// quarantines five of the twenty in service has as many in service after it
// as before, but is refused, 25% against 10%, so padding the inventory
// cannot pass the bound (spec §10; §13 decision 34).
func TestCheckAdmissionIsNotOffsetByTheDevicesAReloadAdds(t *testing.T) {
	now := time.Now()
	var before []admission.Device
	for i := range 20 {
		var attrs map[string]string
		if i < 5 {
			attrs = map[string]string{"site": "dc1"}
		}
		before = append(before, dev(fmt.Sprintf("old-%02d", i), fmt.Sprintf("10.0.4.%d", i+1), attrs))
	}
	after := slices.Clone(before)
	for i := range 5 {
		after = append(after, dev(fmt.Sprintf("new-%02d", i), fmt.Sprintf("10.0.5.%d", i+1), nil))
	}
	old := mustBundle(t, before...)
	padded := quarantineOn(t, after, "dc")
	if got := inServiceCount(padded, now); got != 20 {
		t.Fatalf("the padded bundle has %d devices in service, not 20", got)
	}
	err := CheckAdmission(old, padded, 10, now)
	if err == nil || !strings.Contains(err.Error(), "takes 5 of 20 devices in service out of it (25%)") ||
		!strings.Contains(err.Error(), "it quarantines 5: old-00 (") {
		t.Fatalf("five added offset five quarantined: %v", err)
	}
}

// A swap whose bundle admits no device of a non-empty inventory is refused
// whatever the bound, as a start is (spec §10), and names stopping port49d
// as the deliberate way to take the fleet off.
func TestASwapThatAdmitsNoDeviceIsRefusedWhateverTheBound(t *testing.T) {
	devs := []admission.Device{dev("a", "10.0.3.1", nil), dev("b", "10.0.3.2", nil)}
	old := mustBundle(t, devs...)
	typo, err := Parse([]byte(strings.Replace(withScopes, "cidr: 10.0.0.0/8", "cidr: 11.0.0.0/8", 1)),
		admission.Inventory{Devices: devs}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckAdmission(old, typo, 100, time.Now()); err == nil || !strings.Contains(err.Error(), "admits none of the 2 device(s)") ||
		!strings.Contains(err.Error(), "stop port49d") {
		t.Fatalf("policy reload admitting nothing: %v", err)
	}
	outside := mustBundle(t, dev("a", "192.0.2.1", nil), dev("b", "192.0.2.2", nil))
	if err := Check(old, outside, 100, time.Now()); err == nil || !strings.Contains(err.Error(), "admits none of the 2 device(s)") ||
		!strings.Contains(err.Error(), "stop port49d") {
		t.Fatalf("inventory reload admitting nothing: %v", err)
	}
	// From an old bundle that admitted nothing either, still refused: the
	// bound is not what refuses it.
	if err := Check(outside, outside, 100, time.Now()); err == nil {
		t.Fatal("a bundle admitting nothing was taken")
	}
}

func TestCheckRefusesAnEmptyOrOverShrinkingInventory(t *testing.T) {
	var ten []admission.Device
	for i := 0; i < 10; i++ {
		ten = append(ten, dev(fmt.Sprintf("d%d", i), fmt.Sprintf("10.0.2.%d", i+1), nil))
	}
	old := mustBundle(t, ten...)
	if err := Check(old, mustBundle(t, ten[1:]...), 10, time.Now()); err != nil {
		t.Fatalf("one of ten at 10%%: %v", err)
	}
	err := Check(old, mustBundle(t, ten[2:]...), 10, time.Now())
	if err == nil || !strings.Contains(err.Error(), "removes 2 of 10 devices and refuses 0 more (20%)") ||
		!strings.Contains(err.Error(), "send SIGHUP") {
		t.Fatalf("two of ten at 10%%: %v", err)
	}
	// I4: the same ten kept, two moved out of every key group, is the same
	// loss of service and is refused the same way, naming them.
	moved := append([]admission.Device(nil), ten...)
	moved[0].Addresses = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	moved[1].Addresses = []netip.Addr{netip.MustParseAddr("192.0.2.2")}
	err = Check(old, mustBundle(t, moved...), 10, time.Now())
	if err == nil || !strings.Contains(err.Error(), "refuses 2 more") || !strings.Contains(err.Error(), "d0, d1") {
		t.Fatalf("two of ten newly refused at 10%%: %v", err)
	}
	if err := Check(old, mustBundle(t, ten[2:]...), 100, time.Now()); err != nil {
		t.Fatalf("the bound off: %v", err)
	}
	if err := Check(old, mustBundle(t), 100, time.Now()); err == nil || !strings.Contains(err.Error(), "names no device") ||
		!strings.Contains(err.Error(), "to take the last device off port49, stop port49d; the device then uses its local account") {
		t.Fatalf("empty: %v", err)
	}
}

func TestCheckFromNamesTheFixAndHintsOnlyWhereKeyGroupsWere(t *testing.T) {
	// A policy and inventories as the file's other Check tests build them;
	// old carries no inventory key groups.
	old, new := checkPair(t, 10, 5) // ten devices, then five
	err := CheckFrom(old, new, 10, "fix the source of truth", nil, time.Now())
	if err == nil || !strings.Contains(err.Error(), "fix the source of truth") ||
		strings.Contains(err.Error(), "key_groups was deleted") {
		t.Fatalf("got %v", err)
	}
	// Devices newly refused, from an inventory with no key groups of its
	// own: named, with no hint about a block it never had.
	moved := old.Inventory().Devices
	moved[0].Addresses = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	moved[1].Addresses = []netip.Addr{netip.MustParseAddr("192.0.2.2")}
	err = CheckFrom(old, mustBundle(t, moved...), 10, "fix the source of truth", nil, time.Now())
	if err == nil || !strings.Contains(err.Error(), "newly refused: d0, d1") ||
		strings.Contains(err.Error(), "key_groups was deleted") {
		t.Fatalf("got %v", err)
	}
}

// checkPair is a bundle of before devices and one of the first after of
// them, as TestCheckRefusesAnEmptyOrOverShrinkingInventory builds them: the
// key groups are the policy's, so the inventory carries none.
func checkPair(t *testing.T, before, after int) (*policy.Policy, *policy.Policy) {
	t.Helper()
	var devs []admission.Device
	for i := 0; i < before; i++ {
		devs = append(devs, dev(fmt.Sprintf("d%d", i), fmt.Sprintf("10.0.2.%d", i+1), nil))
	}
	return mustBundle(t, devs...), mustBundle(t, devs[:after]...)
}

// Pre-flight I2: port49d's bound counts a device left with no address, as
// the service's does, and names it.
func TestCheckCountsADeviceLeftWithNoAddress(t *testing.T) {
	pol := []byte(`
platform_set: 1.4.0
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
key_groups: [{match: {attributes: {site: dc1}}, key_ref: lab_key}]
keys: {lab_key: {current: {version: 1, secret_ref: "env:PORT49_KEY_TEST"}}}
`)
	inv := func(addressed bool) admission.Inventory {
		var out admission.Inventory
		for i := 1; i <= 3; i++ {
			d := admission.Device{Name: fmt.Sprintf("leaf-%02d", i), Platform: "arista_eos",
				Attributes: map[string]string{"site": "dc1"}, Transport: admission.TransportTCP}
			if addressed {
				d.Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})}
			}
			out.Devices = append(out.Devices, d)
		}
		return out
	}
	env := policy.Env{}
	old, err := Parse(pol, inv(true), env)
	if err != nil {
		t.Fatal(err)
	}
	bare, err := Parse(pol, inv(false), env)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Unaddressed(old, bare), ","); got != "leaf-01,leaf-02,leaf-03" {
		t.Fatalf("Unaddressed: %q", got)
	}
	err = CheckFrom(old, bare, 10, "fix the source of truth", nil, time.Now())
	if err == nil || !strings.Contains(err.Error(), "removes 0 of 3 devices and refuses 0 more and leaves 3 more with "+
		"no address (100%)") || !strings.Contains(err.Error(), "left with no address: leaf-01, leaf-02, leaf-03") {
		t.Fatalf("got %v", err)
	}
	if err := CheckFrom(old, bare, 100, "fix the source of truth", nil, time.Now()); err != nil {
		t.Fatalf("a bound of 100 is off: %v", err)
	}
	if got := Unaddressed(bare, old); len(got) != 0 {
		t.Fatalf("gaining addresses is not losing them: %v", got)
	}
	if got := Unaddressed(bare, bare); len(got) != 0 {
		t.Fatalf("a device that never had an address did not lose one: %v", got)
	}

	// A device newly refused and stripped too counts once, as refused.
	moved := inv(true)
	moved.Devices[0].Attributes = map[string]string{"site": "dc2"}
	moved.Devices[0].Addresses = nil
	next, err := Parse(pol, moved, env)
	if err != nil {
		t.Fatal(err)
	}
	if r := NewlyRefused(old, next); len(r) != 1 || r[0].Device.Name != "leaf-01" {
		t.Fatalf("NewlyRefused: %v", r)
	}
	if got := Unaddressed(old, next); len(got) != 0 {
		t.Fatalf("a newly refused device is counted twice: %v", got)
	}

	// A device old already refuses was out of service before it lost its
	// address: it is not counted again (review M3).
	was := inv(true)
	was.Devices[0].Attributes = map[string]string{"site": "dc2"}
	before, err := Parse(pol, was, env)
	if err != nil {
		t.Fatal(err)
	}
	if got := Unaddressed(before, next); len(got) != 0 {
		t.Fatalf("an already refused device is counted: %v", got)
	}
	if err := CheckFrom(before, next, 10, "fix the source of truth", nil, time.Now()); err != nil {
		t.Fatalf("stripping an already refused device: %v", err)
	}
}

// An inventory's refusal prints its share rounded up, as the policy's does,
// so 21 of 200 removed over a bound of 10 never reads "(10%)" (task 10
// re-review R2).
func TestCheckPrintsTheShareRoundedUp(t *testing.T) {
	var devs []admission.Device
	for i := range 200 {
		devs = append(devs, dev(fmt.Sprintf("e%03d", i), fmt.Sprintf("10.1.%d.%d", i/200, i%200+1), nil))
	}
	if err := Check(mustBundle(t, devs...), mustBundle(t, devs[21:]...), 10, time.Now()); err == nil ||
		!strings.Contains(err.Error(), "removes 21 of 200 devices and refuses 0 more (11%)") {
		t.Fatalf("%v", err)
	}
}

// port49d's reload guard rewrites four phrases of these refusals for
// port49-broker by their exact text (RaiseBound, KeyRefsFile, StopFleet, StopLast):
// each refusal must still carry its phrase, or the broker's advice is
// port49d's again (Task 18).
func TestTheRefusalsCarryTheWordsThatArePerProcess(t *testing.T) {
	devs := []admission.Device{dev("a", "10.0.3.1", nil), dev("b", "10.0.3.2", nil)}
	old := mustBundle(t, devs...)
	typo, err := Parse([]byte(strings.Replace(withScopes, "cidr: 10.0.0.0/8", "cidr: 11.0.0.0/8", 1)),
		admission.Inventory{Devices: devs}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	none := CheckAdmission(old, typo, 100, time.Now())
	if none == nil || !strings.Contains(none.Error(), KeyRefsFile) || !strings.Contains(none.Error(), StopFleet) {
		t.Fatalf("admits none: %v", none)
	}
	outside := mustBundle(t, dev("a", "192.0.2.1", nil), dev("b", "192.0.2.2", nil))
	if err := Check(old, outside, 100, time.Now()); err == nil || !strings.Contains(err.Error(), KeyRefsFile) ||
		!strings.Contains(err.Error(), StopFleet) {
		t.Fatalf("inventory admits none: %v", err)
	}
	if err := Check(old, mustBundle(t), 100, time.Now()); err == nil || !strings.Contains(err.Error(), StopLast) {
		t.Fatalf("empty inventory: %v", err)
	}
	if !strings.Contains(reloadRemedy, RaiseBound) {
		t.Fatalf("the bound's remedy: %s", reloadRemedy)
	}
}

func TestATransportFlipIsOneSecurityChange(t *testing.T) {
	tcp := dev("leaf-01", "10.0.1.1", map[string]string{"site": "dc1"})
	tls := tcp
	tls.Transport = admission.TransportTLS
	var kinds []string
	for _, c := range Diff(mustBundle(t, tcp), mustBundle(t, tls), time.Now()).Changes {
		if c.Device == "leaf-01" {
			kinds = append(kinds, c.Kind)
			if c.Kind == TransportChanged && (c.From != "tcp" || c.To != "tls" || !c.Security) {
				t.Errorf("transport_changed: %+v", c)
			}
		}
	}
	if !slices.Equal(kinds, []string{TransportChanged}) {
		t.Fatalf("changes for leaf-01: %v, want only transport_changed", kinds)
	}
}

func TestATLSToTCPFlipIsOneSecurityChange(t *testing.T) {
	tls := dev("leaf-01", "10.0.1.1", map[string]string{"site": "dc1"})
	tls.Transport = admission.TransportTLS
	tcp := tls
	tcp.Transport = ""
	var got []Change
	for _, c := range Diff(mustBundle(t, tls), mustBundle(t, tcp), time.Now()).Changes {
		if c.Device == "leaf-01" {
			got = append(got, c)
		}
	}
	if len(got) != 1 || got[0].Kind != TransportChanged || got[0].From != "tls" || got[0].To != "tcp" || !got[0].Security {
		t.Fatalf("changes for leaf-01: %+v, want one security transport_changed tls to tcp", got)
	}
}

const withDenyScope = `
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
  - {name: srx_unpatched, match: {site: dc1}, on_missing: exclude, attached_roles: {humans: [no_reload]}}
roles:
  - {name: r, privilege: readonly, permit: [show **]}
  - {name: no_reload, deny: [reload **]}
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: prod_key}]
`

func TestAScopeLeftByADenyScopeIsASecurityChange(t *testing.T) {
	parse := func(site string) *policy.Policy {
		p, err := Parse([]byte(withDenyScope), admission.Inventory{Devices: []admission.Device{
			dev("srx-01", "10.0.1.1", map[string]string{"site": site})}}, policy.Env{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	rep := Diff(parse("dc1"), parse("lab"), time.Now())
	for _, c := range rep.Changes {
		if c.Kind == ScopeLeft && c.Scope == "srx_unpatched" {
			if !c.Security {
				t.Errorf("a device leaving a deny-bearing scope is not a security change: %+v", c)
			}
			return
		}
	}
	t.Fatalf("no scope_left: %+v", rep.Changes)
}

func TestAPlatformChangeIsASecurityChange(t *testing.T) {
	a, b := dev("sw-01", "10.0.1.1", nil), dev("sw-01", "10.0.1.1", nil)
	b.Platform = "cisco_nxos"
	parse := func(d admission.Device) *policy.Policy {
		p, err := Parse([]byte(withScopes), admission.Inventory{Devices: []admission.Device{d}}, policy.Env{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, c := range Diff(parse(a), parse(b), time.Now()).Changes {
		if c.Kind == PlatformChanged {
			if !c.Security {
				t.Errorf("a platform change is not a security change: %+v", c)
			}
			return
		}
	}
	t.Fatal("no platform_changed")
}

// moves is the address_moved changes of a swap, as "address from>to".
func moves(rep Report) []string {
	var out []string
	for _, c := range rep.Changes {
		if c.Kind == AddressMoved {
			if !c.Security {
				out = append(out, "NOT SECURITY")
			}
			out = append(out, c.Address+" "+c.From+">"+c.Device)
		}
	}
	return out
}

// An address that leaves one device and lands on another in one swap is a
// security record of its own, naming both devices (spec §10): a name now sits
// on hardware that held another's.
func TestAnAddressMovedBetweenDevicesIsOneSecurityChange(t *testing.T) {
	old := mustBundle(t, dev("leaf-01", "10.0.1.1", nil), dev("leaf-02", "10.0.1.2", nil))
	new := mustBundle(t, dev("leaf-01", "10.0.1.1 10.0.1.2", nil), dev("leaf-02", "10.0.1.9", nil))
	got := moves(Diff(old, new, time.Now()))
	if len(got) != 1 || got[0] != "10.0.1.2 leaf-02>leaf-01" {
		t.Fatalf("moves = %v", got)
	}
}

func TestTwoAddressesSwappedBetweenDevicesAreTwoMoves(t *testing.T) {
	old := mustBundle(t, dev("leaf-01", "10.0.1.1", nil), dev("leaf-02", "10.0.1.2", nil))
	new := mustBundle(t, dev("leaf-01", "10.0.1.2", nil), dev("leaf-02", "10.0.1.1", nil))
	got := moves(Diff(old, new, time.Now()))
	if len(got) != 2 || !slices.Contains(got, "10.0.1.2 leaf-02>leaf-01") || !slices.Contains(got, "10.0.1.1 leaf-01>leaf-02") {
		t.Fatalf("moves = %v", got)
	}
}

// A new device on a fresh address, or a device gaining an address nobody
// held, is address_added or device_added and no move.
func TestANewAddressIsNotAMove(t *testing.T) {
	old := mustBundle(t, dev("leaf-01", "10.0.1.1", nil), dev("leaf-02", "10.0.1.2", nil))
	new := mustBundle(t, dev("leaf-01", "10.0.1.1 10.0.1.7", nil), dev("leaf-02", "10.0.1.2", nil),
		dev("leaf-03", "10.0.1.3", nil))
	if got := moves(Diff(old, new, time.Now())); len(got) != 0 {
		t.Fatalf("moves = %v", got)
	}
}

// A renamed device, or a new name on a removed device's address, is the same
// hardware under another name's grants.
func TestAnAddressTakenByANewNameIsAMove(t *testing.T) {
	old := mustBundle(t, dev("leaf-01", "10.0.1.1", nil))
	new := mustBundle(t, dev("leaf-09", "10.0.1.1", nil))
	if got := moves(Diff(old, new, time.Now())); len(got) != 1 || got[0] != "10.0.1.1 leaf-01>leaf-09" {
		t.Fatalf("moves = %v", got)
	}
}

// A move still writes the address_added the destination gained, and the
// address_removed the source lost: each is true of its device.
func TestAMoveKeepsTheAddressAddedAndRemoved(t *testing.T) {
	old := mustBundle(t, dev("leaf-01", "10.0.1.1", nil), dev("leaf-02", "10.0.1.2", nil))
	new := mustBundle(t, dev("leaf-01", "10.0.1.1 10.0.1.2", nil), dev("leaf-02", "10.0.1.9", nil))
	var kinds []string
	for _, c := range Diff(old, new, time.Now()).Changes {
		kinds = append(kinds, c.Kind+" "+c.Device)
	}
	for _, want := range []string{"address_added leaf-01", "address_removed leaf-02", "address_added leaf-02"} {
		if !slices.Contains(kinds, want) {
			t.Errorf("missing %q in %v", want, kinds)
		}
	}
}

// What a port49d sees when the inventory service could not keep a device on
// TLS (spec §10, "A synced device's transport"): after a lost service state,
// transport_changed; after a rename that keeps the address, another device.
func TestWhatARenamedTLSDeviceLeaves(t *testing.T) {
	tls := dev("leaf-01", "10.0.1.1", nil)
	tls.Transport = admission.TransportTLS
	var got []string
	for _, c := range Diff(mustBundle(t, tls), mustBundle(t, dev("leaf-09", "10.0.1.1", nil)), time.Now()).Changes {
		if c.Device == "leaf-01" || c.Device == "leaf-09" {
			got = append(got, c.Kind+" "+c.Device)
		}
	}
	slices.Sort(got)
	if want := []string{AddressMoved + " leaf-09", DeviceAdded + " leaf-09", DeviceRemoved + " leaf-01",
		ScopeJoined + " leaf-09", ScopeLeft + " leaf-01"}; !slices.Equal(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
}

func TestCheckCountsDevicesNobodyCanLogInTo(t *testing.T) {
	var before, after []admission.Device
	for i := range 10 {
		before = append(before, site(fmt.Sprintf("mx%02d", i), fmt.Sprintf("10.0.3.%d", i+1), "dc1"))
		s := "dc1"
		if i < 2 {
			s = "lab"
		}
		after = append(after, site(fmt.Sprintf("mx%02d", i), fmt.Sprintf("10.0.3.%d", i+1), s))
	}
	old, new := siteBundle(t, siteGrants, before...), siteBundle(t, siteGrants, after...)
	err := Check(old, new, 10, time.Now())
	if err == nil || !strings.Contains(err.Error(), "removes 0 of 10 devices and refuses 0 more, and nobody could log in to 2 more (20%)") ||
		!strings.Contains(err.Error(), "nobody could log in to: mx00, mx01") {
		t.Fatalf("%v", err)
	}
	if err := Check(old, new, 20, time.Now()); err != nil {
		t.Fatalf("at 20%%: %v", err)
	}
}

func TestADeviceRefusedAndWithoutAGrantCountsOnce(t *testing.T) {
	// mx00 moves to site lab and to an address no key group covers: refused, not also "nobody could log in".
	old := siteBundle(t, siteGrants, site("mx00", "10.0.3.1", "dc1"), site("mx01", "10.0.3.2", "dc1"))
	new := siteBundle(t, siteGrants, site("mx00", "192.0.2.1", "lab"), site("mx01", "10.0.3.2", "dc1"))
	// At 0, which refuses one device too: at 10 one of two is let go (OverLimit).
	err := Check(old, new, 0, time.Now())
	if err == nil || !strings.Contains(err.Error(), "refuses 1 more (50%)") || strings.Contains(err.Error(), "nobody could log in") {
		t.Fatalf("%v", err)
	}
}

// A fleet of fewer than ten devices has no whole device inside a 10% limit, so the limit alone would refuse every
// removal. One device out of a reload is always allowed while another stays; from two on the percentage decides, and
// an explicit 0 still refuses every removal.
func TestCheckAllowsOneRemovalFromASmallFleet(t *testing.T) {
	var five []admission.Device
	for i := 0; i < 5; i++ {
		five = append(five, dev(fmt.Sprintf("d%d", i), fmt.Sprintf("10.0.2.%d", i+1), nil))
	}
	old := mustBundle(t, five...)
	now := time.Now()
	if err := Check(old, mustBundle(t, five[1:]...), 10, now); err != nil {
		t.Fatalf("one of five at 10%%: %v", err)
	}
	err := Check(old, mustBundle(t, five[2:]...), 10, now)
	if err == nil || !strings.Contains(err.Error(), "removes 2 of 5 devices") {
		t.Fatalf("two of five at 10%%: %v", err)
	}
	if err := Check(old, mustBundle(t, five[1:]...), 0, now); err == nil {
		t.Fatal("one of five at an explicit 0%: allowed, but 0 refuses every removal")
	}
	// One of two leaves one: allowed. One of one is the whole fleet: refused (empty inventory).
	two := mustBundle(t, five[:2]...)
	if err := Check(two, mustBundle(t, five[1:2]...), 10, now); err != nil {
		t.Fatalf("one of two at 10%%: %v", err)
	}
	if err := Check(mustBundle(t, five[:1]...), mustBundle(t), 10, now); err == nil {
		t.Fatal("the last device: allowed")
	}
	// One of one replaced by another is not "another device stays": the fleet is refused as a whole.
	if err := Check(mustBundle(t, five[:1]...), mustBundle(t, five[1:2]...), 10, now); err == nil {
		t.Fatal("the only device replaced by another: allowed")
	}
	// One device newly refused (moved out of every key group) is one device out of service, the same.
	moved := append([]admission.Device(nil), five...)
	moved[0].Addresses = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	if err := Check(old, mustBundle(t, moved...), 10, now); err != nil {
		t.Fatalf("one of five newly refused at 10%%: %v", err)
	}
	// A reload from the inventory service is judged by the plain percentage: the sync that feeds it runs unattended,
	// and one device per sync would empty a fleet.
	if err := CheckFrom(old, mustBundle(t, five[1:]...), 10, "fix the source of truth", nil, now); err == nil {
		t.Fatal("the service's reload allowed one of five")
	}
}

// The policy edit's bound allows one device refused while another stays; two at 10% are refused; an explicit 0 refuses
// one.
func TestCheckAdmissionAllowsOneRefusalFromASmallFleet(t *testing.T) {
	devs := []admission.Device{dev("a", "10.0.3.1", nil), dev("b", "10.0.3.2", nil), dev("c", "10.0.3.3", nil),
		dev("d", "10.0.3.4", nil), dev("e", "10.0.3.5", nil)}
	old := mustBundle(t, devs...)
	narrow := func(cidr string) *policy.Policy {
		t.Helper()
		p, err := Parse([]byte(strings.Replace(withScopes, "cidr: 10.0.0.0/8", "cidr: "+cidr, 1)),
			admission.Inventory{Devices: devs}, policy.Env{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	now := time.Now()
	// 10.0.3.0/30 holds .0 to .3: d and e are refused, two of five.
	if err := CheckAdmission(old, narrow("10.0.3.0/30"), 10, now); err == nil {
		t.Fatal("two of five refused at 10%: allowed")
	}
	// 10.0.3.0/29 holds .0 to .7: nobody refused. To refuse exactly one, pin e out with a /30 plus a second group.
	one := strings.Replace(withScopes, "key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: prod_key}]",
		"key_groups: [{match: {cidr: 10.0.3.0/30}, key_ref: prod_key}, {match: {cidr: 10.0.3.4/32}, key_ref: prod_key}]", 1)
	p, err := Parse([]byte(one), admission.Inventory{Devices: devs}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckAdmission(old, p, 10, now); err != nil {
		t.Fatalf("one of five refused at 10%%: %v", err)
	}
	if err := CheckAdmission(old, p, 0, now); err == nil {
		t.Fatal("one of five refused at an explicit 0%: allowed")
	}
}

// An approved removal is left out of the limit under the reason its entry names, and no other.
func TestCheckFromExcusesOnlyWhatWasApproved(t *testing.T) {
	now := time.Now()
	const fix = "fix the source of truth"
	counts := func(t *testing.T, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want a refusal with %q, got %v", want, err)
		}
	}
	t.Run("removed", func(t *testing.T) {
		old, new := checkPair(t, 10, 5)
		all := map[string]string{"d5": Removed, "d6": Removed, "d7": Removed, "d8": Removed, "d9": Removed}
		if err := CheckFrom(old, new, 10, fix, all, now); err != nil {
			t.Fatalf("all five approved: %v", err)
		}
		part := map[string]string{"d5": Removed, "d6": Removed, "d7": Removed}
		counts(t, CheckFrom(old, new, 10, fix, part, now), "removes 2 of 10 devices")
		counts(t, CheckFrom(old, new, 10, fix, part, now), "(3 more were approved and are not counted)")
		// The same names under another reason excuse nothing, and a name that is still there excuses nothing either.
		wrong := map[string]string{"d5": NoLogin, "d6": Refused, "d7": NoAddress, "d8": Removed, "d9": Removed, "d0": Removed}
		counts(t, CheckFrom(old, new, 10, fix, wrong, now), "removes 3 of 10 devices")
		// Nil, as Check passes it, is the old behaviour.
		counts(t, CheckFrom(old, new, 10, fix, nil, now), "removes 5 of 10 devices")
		if err := CheckFrom(old, new, 10, fix, nil, now); strings.Contains(err.Error(), "approved") {
			t.Fatalf("says nothing was approved: %v", err)
		}
	})
	t.Run("refused", func(t *testing.T) {
		old, _ := checkPair(t, 10, 10)
		moved := old.Inventory().Devices
		for i := 0; i < 4; i++ {
			moved[i].Addresses = []netip.Addr{netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1))}
		}
		next := mustBundle(t, moved...)
		if err := CheckFrom(old, next, 10, fix, map[string]string{"d0": Refused, "d1": Refused, "d2": Refused, "d3": Refused}, now); err != nil {
			t.Fatalf("all four approved: %v", err)
		}
		counts(t, CheckFrom(old, next, 10, fix, map[string]string{"d0": Refused, "d1": Refused}, now), "refuses 2 more")
		counts(t, CheckFrom(old, next, 10, fix, map[string]string{"d0": Refused, "d1": Refused}, now), "(2 more were approved and are not counted)")
		counts(t, CheckFrom(old, next, 10, fix, map[string]string{"d0": Removed, "d1": NoLogin, "d2": NoAddress, "d3": "x"}, now), "refuses 4 more")
	})
	t.Run("no address", func(t *testing.T) {
		pol := []byte("platform_set: 1.4.0\nscopes: [{name: all_devices, match: {}}]\nroles: [{name: r, privilege: admin, permit: [\"**\"]}]\n" +
			"subjects: [{name: s, principal: [\"user:alice@example.com\"], username: alice, token_ttl: 60s}]\n" +
			"grants: [{subject: s, scope: all_devices, roles: [r]}]\n" +
			"key_groups: [{match: {attributes: {site: dc1}}, key_ref: lab_key}]\n" +
			"keys: {lab_key: {current: {version: 1, secret_ref: \"env:PORT49_KEY_TEST\"}}}\n")
		inv := func(addressed bool) admission.Inventory {
			var out admission.Inventory
			for i := 1; i <= 3; i++ {
				d := admission.Device{Name: fmt.Sprintf("leaf-%02d", i), Platform: "arista_eos",
					Attributes: map[string]string{"site": "dc1"}, Transport: admission.TransportTCP}
				if addressed {
					d.Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})}
				}
				out.Devices = append(out.Devices, d)
			}
			return out
		}
		old, err := Parse(pol, inv(true), policy.Env{})
		if err != nil {
			t.Fatal(err)
		}
		bare, err := Parse(pol, inv(false), policy.Env{})
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckFrom(old, bare, 10, fix, map[string]string{"leaf-01": NoAddress, "leaf-02": NoAddress, "leaf-03": NoAddress}, now); err != nil {
			t.Fatalf("all three approved: %v", err)
		}
		counts(t, CheckFrom(old, bare, 10, fix, map[string]string{"leaf-01": NoAddress, "leaf-02": NoAddress}, now),
			"leaves 1 more with no address")
		counts(t, CheckFrom(old, bare, 10, fix, map[string]string{"leaf-01": NoAddress, "leaf-02": NoAddress}, now),
			"(2 more were approved and are not counted)")
		counts(t, CheckFrom(old, bare, 10, fix, map[string]string{"leaf-01": Removed, "leaf-02": Refused, "leaf-03": NoLogin}, now),
			"leaves 3 more with no address")
	})
	t.Run("no login", func(t *testing.T) {
		var was, now2 []admission.Device
		for i := 0; i < 10; i++ {
			site := "dc1"
			was = append(was, dev(fmt.Sprintf("d%d", i), fmt.Sprintf("10.0.2.%d", i+1), map[string]string{"site": site}))
			if i < 4 {
				site = "lab" // a scope no grant uses
			}
			now2 = append(now2, dev(fmt.Sprintf("d%d", i), fmt.Sprintf("10.0.2.%d", i+1), map[string]string{"site": site}))
		}
		old, next := accessBundle(t, accessPolicy, was...), accessBundle(t, accessPolicy, now2...)
		counts(t, CheckFrom(old, next, 10, fix, nil, now), "nobody could log in to 4 more")
		if err := CheckFrom(old, next, 10, fix, map[string]string{"d0": NoLogin, "d1": NoLogin, "d2": NoLogin, "d3": NoLogin}, now); err != nil {
			t.Fatalf("all four approved: %v", err)
		}
		counts(t, CheckFrom(old, next, 10, fix, map[string]string{"d0": NoLogin, "d1": NoLogin}, now), "nobody could log in to 2 more")
		counts(t, CheckFrom(old, next, 10, fix, map[string]string{"d0": NoLogin, "d1": NoLogin}, now), "(2 more were approved and are not counted)")
		counts(t, CheckFrom(old, next, 10, fix, map[string]string{"d0": Removed, "d1": Refused, "d2": NoAddress, "d3": "x"}, now),
			"nobody could log in to 4 more")
	})
	t.Run("the empty list is never excused", func(t *testing.T) {
		old, _ := checkPair(t, 3, 3)
		all := map[string]string{"d0": Removed, "d1": Removed, "d2": Removed}
		counts(t, CheckFrom(old, mustBundle(t), 10, fix, all, now), "names no device")
	})
}

// Approved devices stay in the total: 80 approved of 100 and 10 more lost is 10 of 100, as much as the limit allows with no
// approval at all. Judged by the other 20 alone it would be 10 of 20.
func TestApprovedDevicesStayInTheTotal(t *testing.T) {
	old, new := checkPair(t, 100, 10)
	approved := map[string]string{}
	for i := 20; i < 100; i++ {
		approved[fmt.Sprint("d", i)] = Removed
	}
	// d10..d19 are gone and not approved: 10 of 100.
	if err := CheckFrom(old, new, 10, "fix the source of truth", approved, time.Now()); err != nil {
		t.Fatalf("10 of 100 not approved, with 80 approved: %v", err)
	}
	approved["d99"] = "no_login" // not an approval of this loss
	delete(approved, "d98")
	err := CheckFrom(old, new, 10, "fix the source of truth", approved, time.Now())
	if err == nil || !strings.Contains(err.Error(), "removes 12 of 100") || !strings.Contains(err.Error(), "removed and not approved: d10, d11, d12, d13, d14 and 7 more") {
		t.Fatalf("12 of 100: %v", err)
	}
}

// A device that is refused and also has no access counts once, under refused: an approval as refused covers it whole.
func TestADeviceRefusedAndWithoutAccessIsExcusedByTheApprovalForRefused(t *testing.T) {
	var was, now2 []admission.Device
	for i := 0; i < 10; i++ {
		was = append(was, dev(fmt.Sprintf("d%d", i), fmt.Sprintf("10.0.2.%d", i+1), map[string]string{"site": "dc1"}))
		d := dev(fmt.Sprintf("d%d", i), fmt.Sprintf("10.0.2.%d", i+1), map[string]string{"site": "dc1"})
		if i < 3 {
			d.Addresses = []netip.Addr{netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1))} // no key group admits it
			d.Attributes = map[string]string{"site": "lab"}                                 // and no grant reaches it
		}
		now2 = append(now2, d)
	}
	old, next := accessBundle(t, accessPolicy, was...), accessBundle(t, accessPolicy, now2...)
	l := lossesOf(old, next, time.Now())
	if len(l.refused) != 3 || len(l.lost) != 0 {
		t.Fatalf("the fixture is not the case: refused %d, lost %d", len(l.refused), len(l.lost))
	}
	if err := CheckFrom(old, next, 10, "fix", map[string]string{"d0": Refused, "d1": Refused, "d2": Refused}, time.Now()); err != nil {
		t.Fatalf("approved as refused: %v", err)
	}
	if err := CheckFrom(old, next, 10, "fix", map[string]string{"d0": NoLogin, "d1": NoLogin, "d2": NoLogin}, time.Now()); err == nil {
		t.Fatal("approved as no_login, but counted as refused")
	}
}

func TestApprovedUsedNamesWhatTheLimitLeftOut(t *testing.T) {
	old, new := checkPair(t, 10, 5)
	got := ApprovedUsed(old, new, map[string]string{"d5": Removed, "d7": Removed, "d8": NoLogin, "d0": Removed, "x": Removed}, time.Now())
	if strings.Join(got, ",") != "d5,d7" {
		t.Fatalf("got %v", got)
	}
	if ApprovedUsed(old, new, nil, time.Now()) != nil {
		t.Fatal("nothing approved, something used")
	}
}

// A list over the limit from the service says that port49d may have missed lists, since the service counts the hour; a file's reload does not.
func TestARefusedListFromTheServiceSaysPort49dMayHaveMissedLists(t *testing.T) {
	old, new := checkPair(t, 10, 5)
	err := CheckFrom(old, new, 10, "fix the source of truth", nil, time.Now())
	if err == nil || !strings.Contains(err.Error(), "port49d missed lists") || !strings.Contains(err.Error(), RaiseBound) {
		t.Fatalf("%v", err)
	}
	if err = CheckFrom(old, new, 10, "fix the file", nil, time.Now()); err == nil || strings.Contains(err.Error(), "missed lists") {
		t.Fatalf("%v", err)
	}
}

// With nothing approved the refusal names the devices too, and does not say "not approved": nothing was.
func TestCheckFromNamesTheRemovedDevicesWhenNoneWasApproved(t *testing.T) {
	old, new := checkPair(t, 100, 88)
	err := CheckFrom(old, new, 10, "fix the source of truth", nil, time.Now())
	if err == nil || !strings.Contains(err.Error(), "; removed: d88, d89, d90, d91, d92 and 7 more") || strings.Contains(err.Error(), "not approved") {
		t.Fatalf("12 of 100: %v", err)
	}
}
