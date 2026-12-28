package inventory

import (
	"fmt"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
)

// guardedPolicy has a deny and a second factor on the devices of one site, and a key by address, so that the guards of the other
// limits (a key change, an access lost) do not apply when the site goes. With keyGroup, devices of the site core have a key of their own.
func guardedPolicy(mfa string, keyGroup bool) string {
	keys, groups := "", "key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: lab_key}]\n"
	if keyGroup {
		keys = "keys:\n  core: {current: {version: 1, secret_ref: \"file:/k/core\"}}\n  lab_key: {current: {version: 1, secret_ref: \"file:/k/lab\"}}\n"
		groups = "key_groups:\n  - {match: {attributes: {site: core}}, key_ref: core}\n  - {match: {cidr: 10.0.0.0/8}, key_ref: lab_key}\n"
	}
	return `
platform_set: 1.0.0
scopes:
  - {name: all_devices, match: {}}
  - {name: guarded, match: {site: room}, on_missing: exclude` + mfa + `}
roles:
  - {name: r, privilege: admin, permit: ["**"]}
  - {name: no_disruptive, deny: [reload **]}
subjects: [{name: s, identity: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants:
  - {subject: s, scope: all_devices, roles: [r]}
  - {subject: s, scope: guarded, roles: [no_disruptive]}
` + keys + groups
}

const mfaOn = `, security_log: true, per_login_mfa: {accept: [hardware_key_touch], reuse_for: 5m}`

// setAttr sets attr to v on the devices whose index is in idx (all when idx is nil), and unsets it when v is "".
func setAttr(inv admission.Inventory, attr, v string, idx ...int) admission.Inventory {
	out := admission.Inventory{Devices: append([]admission.Device(nil), inv.Devices...)}
	for i := range out.Devices {
		if len(idx) > 0 && !contains(idx, i) {
			continue
		}
		attrs := map[string]string{}
		for k, x := range inv.Devices[i].Attributes {
			attrs[k] = x
		}
		if v == "" {
			delete(attrs, attr)
		} else {
			attrs[attr] = v
		}
		out.Devices[i].Attributes = attrs
	}
	return out
}

func contains(idx []int, i int) bool {
	for _, x := range idx {
		if x == i {
			return true
		}
	}
	return false
}

func upto(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

func lostRig(t *testing.T, policy string, inv admission.Inventory) *syncRig {
	t.Helper()
	rig := newSyncRig(t, policy, inv)
	rig.s.Bounds["a"], rig.s.Default = 10, 10
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v %s", res, rig.out)
	}
	return rig
}

// heldFor is that the sync held devices for a lost attribute, kept them as they were, and said each of parts.
func heldFor(t *testing.T, res Result, parts ...string) {
	t.Helper()
	if len(res.HeldRemovals) == 0 {
		t.Fatalf("nothing held: %+v", res)
	}
	for _, r := range res.HeldRemovals {
		if r.How != AttributeLost {
			t.Errorf("%s is held for %s", r.Device, r.How)
		}
	}
	for _, p := range parts {
		if !strings.Contains(res.HeldSummary, p) {
			t.Errorf("want %q in %q", p, res.HeldSummary)
		}
	}
}

func notHeldForLoss(t *testing.T, name string, res Result) {
	t.Helper()
	if res.Outcome == OutcomeRefused {
		t.Fatalf("%s: %s", name, res.Reason)
	}
	for _, r := range res.HeldRemovals {
		if r.How == AttributeLost {
			t.Errorf("%s: %s is held", name, r.Device)
		}
	}
}

// Devices are counted, not sources: a loss that is over the source's limit and on more than one device is refused, with a deny and with a
// second factor, and a loss under it, or on one device, passes. What is refused waits, as it was, for approval.
func TestADeviceCountDecidesIfALostAttributeIsRefused(t *testing.T) {
	tests := []struct {
		name    string
		mfa     string
		devices int
		lose    int // how many devices lose site
		refused bool
	}{
		{"every device, a deny", "", 40, 40, true},
		{"every device, a second factor", mfaOn, 40, 40, true},
		{"all but one (D3)", "", 40, 39, true},
		{"one over the limit", "", 40, 5, true},
		{"exactly at the limit", "", 40, 4, false},
		{"one flag cleared of five (D4)", "", 5, 1, false},
		{"one flag cleared of forty (D4)", "", 40, 1, false},
		{"two of five", "", 5, 2, true},
	}
	for _, c := range tests {
		rig := lostRig(t, guardedPolicy(c.mfa, false), at("room", c.devices))
		before := rig.s.Current().Doc.Bundle
		rig.src.inv = setAttr(rig.src.inv, "site", "", upto(c.lose)...)
		res := rig.sync(t)
		if c.refused {
			heldFor(t, res, "devices of source a lost an attribute", "site on", "scope guarded", "site: none", "approve it")
			if rig.s.Current().Doc.Bundle != before || len(res.HeldRemovals) != c.lose {
				t.Errorf("%s: the devices in force changed, or %d are held", c.name, len(res.HeldRemovals))
			}
		} else {
			notHeldForLoss(t, c.name, res)
		}
	}
}

// A device that is removed is a removal, not a loss: the only device with the flag going doesn't refuse.
func TestARemovedDeviceIsNotALostAttribute(t *testing.T) {
	rig := lostRig(t, guardedPolicy("", false), at("room", 40))
	inv := rig.src.inv
	rig.src.inv = admission.Inventory{Devices: inv.Devices[2:]} // two devices that had the site leave: 5%, under the removal limit
	notHeldForLoss(t, "removed", rig.sync(t))
}

// A value that changes to another is no loss.
func TestAChangedValueIsNoLoss(t *testing.T) {
	rig := lostRig(t, guardedPolicy("", false), at("room", 40))
	rig.src.inv = setAttr(rig.src.inv, "site", "elsewhere")
	notHeldForLoss(t, "changed", rig.sync(t))
}

// Held devices don't hide it (D1): five devices keep their key by site core, which holds them, and the other 35 lose the site.
func TestHeldDevicesDoNotHideALostAttribute(t *testing.T) {
	inv := at("room", 40)
	inv = setAttr(inv, "site", "core", upto(5)...)
	rig := lostRig(t, guardedPolicy("", true), inv)
	rig.src.inv = setAttr(rig.src.inv, "site", "")
	heldFor(t, rig.sync(t), "40 of 40 devices of source a")
}

// Renaming the source in the same edit hides nothing (D2): the devices are followed by name, and judged by the limit of the source that had them.
func TestRenamingTheSourceHidesNoLoss(t *testing.T) {
	rig := lostRig(t, guardedPolicy("", false), at("room", 40))
	rig.src.name = "b"
	rig.s.Bounds = map[string]int{"b": 100} // the new name's limit is no way out for the old
	rig.src.inv = setAttr(rig.src.inv, "site", "")
	heldFor(t, rig.sync(t), "source a")
}

// Every source is judged by its own limit (D6): a at 100 doesn't hide b's loss.
func TestASourceAt100DoesNotHideAnother(t *testing.T) {
	rig := newSyncRig(t, guardedPolicy("", false), at("room", 20))
	second := &memSource{name: "b", inv: at("room", 40)}
	second.inv.Devices = second.inv.Devices[20:]
	rig.s.Sources = append(rig.s.Sources, second)
	rig.s.Bounds["a"], rig.s.Bounds["b"], rig.s.Default = 100, 10, 10
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v %s", res, rig.out)
	}
	rig.src.inv = setAttr(rig.src.inv, "site", "")
	second.inv = setAttr(second.inv, "site", "")
	res := rig.sync(t)
	heldFor(t, res, "of source b")
	if strings.Contains(res.Reason, "of source a") {
		t.Errorf("a is at 100: %s", res.Reason)
	}
}

// Only the source that lost it is named.
func TestTwoSourcesOnlyOneLosesTheAttribute(t *testing.T) {
	rig := newSyncRig(t, guardedPolicy("", false), at("room", 20))
	second := &memSource{name: "b", inv: at("room", 40)}
	second.inv.Devices = second.inv.Devices[20:]
	rig.s.Sources = append(rig.s.Sources, second)
	rig.s.Bounds["b"] = 10
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v %s", res, rig.out)
	}
	rig.src.inv = setAttr(rig.src.inv, "site", "")
	res := rig.sync(t)
	heldFor(t, res, "of source a")
	if strings.Contains(res.Reason, "source b") {
		t.Errorf("%s", res.Reason)
	}
}

// Any attribute a scope names counts: a field renamed or mistyped in map, and role: none. Every lost attribute is named with its count.
func TestAnyAttributeAScopeNamesIsRefusedAndNamed(t *testing.T) {
	for _, attr := range []string{"pci", "role"} {
		pol := strings.Replace(guardedPolicy("", false), "match: {site: room}", "match: {"+attr+": yes}", 1)
		rig := newSyncRig(t, pol, setAttr(at("room", 40), attr, "yes"))
		if res := rig.sync(t); res.Outcome != OutcomePublished {
			t.Fatalf("%s: %+v", attr, res)
		}
		rig.src.inv = setAttr(rig.src.inv, attr, "")
		heldFor(t, rig.sync(t), "40 of 40 devices of source a", attr+" on 40 devices, used in scope guarded")
	}
	// Two attributes at once are both said.
	pol := strings.Replace(guardedPolicy("", false), "match: {site: room}", "match: {site: room, pci: yes}", 1)
	rig := newSyncRig(t, pol, setAttr(at("room", 40), "pci", "yes"))
	rig.sync(t)
	rig.src.inv = setAttr(setAttr(rig.src.inv, "pci", ""), "site", "")
	heldFor(t, rig.sync(t), "pci on 40 devices", "site on 40 devices")
}

// A key group that names the attribute counts too, and says so.
func TestAKeyGroupThatNamesTheLostAttributeIsSaid(t *testing.T) {
	pol := strings.Replace(guardedPolicy("", true), "match: {attributes: {site: core}}, key_ref: core", "match: {attributes: {site: room}}, key_ref: lab_key", 1)
	rig := lostRig(t, pol, at("room", 40))
	rig.src.inv = setAttr(rig.src.inv, "site", "")
	heldFor(t, rig.sync(t), "key group lab_key")
}

// A policy that doesn't name the attribute passes, and a first sync has nothing to lose.
func TestAPolicyThatDoesNotNameTheAttributePasses(t *testing.T) {
	rig := lostRig(t, guardedPolicy("", false), at("room", 40))
	rig.src.inv = setAttr(rig.src.inv, "rack", "r1")
	notHeldForLoss(t, "rack", rig.sync(t))
	rig = newSyncRig(t, syncPolicy, at("room", 40)) // no scope names site
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatal(res)
	}
	rig.src.inv = setAttr(rig.src.inv, "site", "")
	notHeldForLoss(t, "site not named", rig.sync(t))
}

// The limit at 100 lets it go, and a restart in between doesn't change the answer.
func TestTheLimitAt100LetsItGoAndARestartKeepsTheCheck(t *testing.T) {
	rig := lostRig(t, guardedPolicy("", false), at("room", 40))
	rig.src.inv = setAttr(rig.src.inv, "site", "")
	heldFor(t, rig.sync(t), "40 of 40 devices of source a")
	rig.s = rig.syncer(rig.s.Key)
	if err := rig.s.Restore(t.Context()); err != nil {
		t.Fatal(err)
	}
	heldFor(t, rig.sync(t), "40 of 40 devices of source a")
	rig.s.Bounds["a"] = 100
	notHeldForLoss(t, "limit 100", rig.sync(t))
}

// The floor of one is the one the other limits have: a limit of 0 refuses a single device, and so does a source of one device.
func TestTheFloorOfOneHasTheEdgesOfTheOtherLimits(t *testing.T) {
	rig := lostRig(t, guardedPolicy("", false), at("room", 12))
	rig.s.Bounds["a"] = 0
	rig.src.inv = setAttr(rig.src.inv, "site", "", 0)
	heldFor(t, rig.sync(t), "1 of 12 devices of source a")

	// Twelve sources of one device each, all losing site in one sync.
	rig = newSyncRig(t, guardedPolicy("", false), at("room", 1))
	srcs := []Source{rig.src}
	mems := []*memSource{rig.src}
	for i := 1; i < 12; i++ {
		m := &memSource{name: fmt.Sprintf("s%d", i), inv: at("room", 12)}
		m.inv.Devices = m.inv.Devices[i : i+1]
		srcs, mems = append(srcs, m), append(mems, m)
		rig.s.Bounds[m.name] = 10
	}
	rig.s.Sources = srcs
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v %s", res, rig.out)
	}
	for _, m := range mems {
		m.inv = setAttr(m.inv, "site", "")
	}
	heldFor(t, rig.sync(t), "1 of 1 devices of source")
}

// A source that lost a little, under its limit, doesn't stop the judging of the ones after it.
func TestASourceThatMayLoseOneDoesNotHideTheNext(t *testing.T) {
	rig := newSyncRig(t, guardedPolicy("", false), at("room", 40))
	second := &memSource{name: "b", inv: at("room", 80)}
	second.inv.Devices = second.inv.Devices[40:]
	rig.s.Sources = append(rig.s.Sources, second)
	rig.s.Bounds["a"], rig.s.Bounds["b"], rig.s.Default = 10, 10, 10
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v %s", res, rig.out)
	}
	rig.src.inv = setAttr(rig.src.inv, "site", "", 0) // a: one of forty, allowed
	second.inv = setAttr(second.inv, "site", "")      // b: all
	res := rig.sync(t)
	heldFor(t, res, "40 of 40 devices of source b")
	if strings.Contains(res.Reason, "of source a") {
		t.Errorf("%s", res.Reason)
	}
}

// For a source that is not in the file any more, the devices wait under its old name, judged by the top-level limit.
func TestARenamedSourceIsJudgedByTheTopLevelLimit(t *testing.T) {
	rig := lostRig(t, guardedPolicy("", false), at("room", 40))
	rig.src.name = "b"
	delete(rig.s.Bounds, "a")
	rig.s.Bounds["b"] = 100 // the new name's limit does not count for the devices of the old
	rig.src.inv = setAttr(rig.src.inv, "site", "")
	res := rig.sync(t)
	heldFor(t, res, "devices of source a")
	if res.HeldRemovals[0].Source != "a" {
		t.Errorf("%+v", res.HeldRemovals[0])
	}
}

// A loss over the limit holds those devices as they were, and the rest of the sync goes through.
func TestALostAttributeHoldsItsDevicesAndPublishesTheRest(t *testing.T) {
	rig := lostRig(t, guardedPolicy("", false), at("room", 40))
	inv := setAttr(rig.src.inv, "site", "", 0, 1, 2, 3, 4) // five lose it
	for i := 0; i < 5; i++ {
		inv.Devices[i].Addresses = nil // they lost their address as well, and are held once, for what port49d counts
	}
	more := at("room", 46).Devices[40:]
	inv.Devices = append(inv.Devices, more...) // six new devices
	rig.src.inv = inv
	res := rig.sync(t)
	if len(res.HeldRemovals) != 5 || res.HeldRemovals[0].How != "refused" {
		t.Fatalf("held once, for the key: %+v", res.HeldRemovals)
	}
	first := res
	// With the address back, the attribute alone: the same five wait for it.
	rig.src.inv = setAttr(at("room", 46), "site", "", 0, 1, 2, 3, 4)
	res = rig.sync(t)
	heldFor(t, res, "5 of 46 devices of source a")
	site := func(name string) string {
		for _, d := range rig.s.Current().Inv.Devices {
			if d.Name == name {
				return d.Attributes["site"]
			}
		}
		return "not in force"
	}
	if first.Outcome != OutcomePublished || len(res.HeldRemovals) != 5 || site("leaf-01") != "room" || site("leaf-46") != "room" {
		t.Fatalf("%+v", res)
	}
	if res.HeldRemovals[0].Was == res.HeldRemovals[0].Now || res.HeldRemovals[0].Now == "" {
		t.Errorf("the record hashes: %+v", res.HeldRemovals[0])
	}
}
