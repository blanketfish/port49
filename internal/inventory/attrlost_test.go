package inventory

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
)

// guardedPolicy has a deny and a second factor on the devices of one site, and a key by address, so that the guards of the other
// limits (a key change, an access lost) do not apply when the site goes.
func guardedPolicy(mfa string) string {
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
key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: lab_key}]
`
}

const mfaOn = `, security_log: true, per_login_mfa: {accept: [hardware_key_touch], reuse_for: 5m}`

func withAttr(inv admission.Inventory, attr, v string) admission.Inventory {
	out := admission.Inventory{Devices: append([]admission.Device(nil), inv.Devices...)}
	for i := range out.Devices {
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

func lostRig(t *testing.T, policy string) *syncRig {
	t.Helper()
	rig := newSyncRig(t, policy, at("room", 40))
	rig.s.Bounds["a"], rig.s.Default = 10, 10
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v %s", res, rig.out)
	}
	return rig
}

func refusedFor(t *testing.T, res Result, parts ...string) {
	t.Helper()
	if res.Outcome != OutcomeRefused {
		t.Fatalf("%+v", res)
	}
	for _, p := range parts {
		if !strings.Contains(res.Reason, p) {
			t.Errorf("want %q in %q", p, res.Reason)
		}
	}
}

// A source whose devices all lose an attribute that a scope names is refused, with a deny and with a second factor, and the list in force stays.
func TestASourceThatLosesAnAttributeAScopeNamesIsRefused(t *testing.T) {
	for name, pol := range map[string]string{"a deny": guardedPolicy(""), "a second factor": guardedPolicy(mfaOn)} {
		rig := lostRig(t, pol)
		before := rig.s.Current().Raw
		rig.src.inv = withAttr(rig.src.inv, "site", "") // site: none
		res := rig.sync(t)
		refusedFor(t, res, "no device of source a has site any more", "scope guarded", "a deny or a second factor", "safety.max_removed_percent: 100")
		if string(rig.s.Current().Raw) != string(before) {
			t.Errorf("%s: the list in force changed", name)
		}
	}
}

// The same for a mistyped custom field and for `role: none`: any attribute a scope names.
func TestAnyAttributeALostScopeNamesIsRefused(t *testing.T) {
	for _, attr := range []string{"pci", "role"} { // a field renamed or mistyped in map; role: none
		pol := strings.Replace(guardedPolicy(""), "match: {site: room}", "match: {"+attr+": yes}", 1)
		rig := newSyncRig(t, pol, withAttr(at("room", 40), attr, "yes"))
		if res := rig.sync(t); res.Outcome != OutcomePublished {
			t.Fatalf("%s: %+v", attr, res)
		}
		rig.src.inv = withAttr(rig.src.inv, attr, "")
		refusedFor(t, rig.sync(t), "no device of source a has "+attr+" any more", "scope guarded")
	}
}

// A key group that names the attribute counts too, and says so.
func TestAKeyGroupThatNamesTheLostAttributeIsSaid(t *testing.T) {
	pol := strings.Replace(guardedPolicy(""), "key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: lab_key}]", "keys:\n  room: {current: {version: 1, secret_ref: \"file:/k/room\"}}\n  lab_key: {current: {version: 1, secret_ref: \"file:/k/lab\"}}\nkey_groups:\n  - {match: {attributes: {site: room}}, key_ref: lab_key}\n  - {match: {cidr: 10.0.0.0/8}, key_ref: lab_key}", 1)
	rig := lostRig(t, pol)
	rig.src.inv = withAttr(rig.src.inv, "site", "")
	res := rig.sync(t)
	if res.Outcome != OutcomeRefused || !strings.Contains(res.Reason, "key group lab_key") {
		t.Errorf("%+v", res)
	}
}

// A policy that doesn't name the attribute passes, and so does one value changing to another.
func TestAPolicyThatDoesNotNameTheAttributePasses(t *testing.T) {
	rig := lostRig(t, guardedPolicy(""))
	rig.src.inv = withAttr(rig.src.inv, "rack", "r1")
	if res := rig.sync(t); res.Outcome == OutcomeRefused {
		t.Errorf("%+v", res)
	}
	rig = newSyncRig(t, syncPolicy, at("room", 40)) // no scope names site
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatal(res)
	}
	rig.src.inv = withAttr(rig.src.inv, "site", "")
	if res := rig.sync(t); res.Outcome == OutcomeRefused {
		t.Errorf("a policy that doesn't name site: %+v", res)
	}
}

// Only the source that lost it is named; the other source that still has it doesn't hide the loss, and a first sync passes.
func TestTwoSourcesOnlyOneLosesTheAttribute(t *testing.T) {
	rig := newSyncRig(t, guardedPolicy(""), at("room", 20))
	second := &memSource{name: "b", inv: at("room", 0)}
	for i := 0; i < 20; i++ {
		d := at("room", 40).Devices[20+i]
		second.inv.Devices = append(second.inv.Devices, d)
	}
	rig.s.Sources = append(rig.s.Sources, second)
	rig.s.Bounds["b"] = 10
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v %s", res, rig.out)
	}
	rig.src.inv = withAttr(rig.src.inv, "site", "")
	res := rig.sync(t)
	refusedFor(t, res, "no device of source a has site any more")
	if strings.Contains(res.Reason, "source b") {
		t.Errorf("%s", res.Reason)
	}
}

// The way out is the source's limit at 100, and a restart in between doesn't change the answer.
func TestTheLimitAt100IsTheWayOutAndARestartKeepsTheCheck(t *testing.T) {
	rig := lostRig(t, guardedPolicy(""))
	rig.src.inv = withAttr(rig.src.inv, "site", "")
	refusedFor(t, rig.sync(t), "no device of source a has site")
	restarted := rig.syncer(rig.s.Key)
	rig.s = restarted
	if err := rig.s.Restore(t.Context()); err != nil {
		t.Fatal(err)
	}
	refusedFor(t, rig.sync(t), "no device of source a has site")
	rig.s.Bounds["a"] = 100
	if res := rig.sync(t); res.Outcome == OutcomeRefused && strings.Contains(res.Reason, "has site any more") {
		t.Errorf("limit 100: %+v", res)
	}
}
