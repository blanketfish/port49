//go:build linux

package port49d

import (
	"crypto/ed25519"
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/policy"
)

// compareRig is a port49d that has the devices old: after an inventory file (onFile), with the 10 % and 3 limits of a start,
// or on a list of the service that it stored.
func compareRig(t *testing.T, onFile bool, old []admission.Device) *serviceRig {
	t.Helper()
	return compareRigWith(t, onFile, old, sitePolicy)
}

func compareRigWith(t *testing.T, onFile bool, old []admission.Device, policyBody string) *serviceRig {
	t.Helper()
	rig := newServiceRig(t, policyBody)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.receive(rig.doc(t, 1, policyBody, 0, old...))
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

// touchPolicy is sitePolicy with a scope that asks for a security key touch from the devices with tier core.
const touchPolicy = `
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
  - {name: core_tier, match: {tier: core}, on_missing: exclude, security_log: true, per_login_mfa: {accept: [hardware_key_touch]}}
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
key_groups: [{match: {attributes: {site: room}}, key_ref: k}, {match: {attributes: {site: core}}, key_ref: core}]
` + runKeys + "  core:\n    current: {version: 1, secret_ref: env:PORT49_KEY_CORE}\n"

func onPlatform(ds []admission.Device, name string) []admission.Device {
	out := slices.Clone(ds)
	for i := range out {
		out[i].Platform = name
	}
	return out
}

func inTier(ds []admission.Device, tier string) []admission.Device {
	out := slices.Clone(ds)
	for i := range out {
		attrs := map[string]string{"tier": tier}
		for k, v := range out[i].Attributes {
			attrs[k] = v
		}
		out[i].Attributes = attrs
	}
	return out
}

// whatLoginsDo is what each subject's login to each device named is, from the policy's own decisions: whether it resolves, what it
// is held to, and what the device would be told of three commands. It is the oracle that the table below holds compare to.
func whatLoginsDo(p *policy.Policy, devices []admission.Device, now time.Time) map[string]string {
	out := map[string]string{}
	for _, d := range devices {
		var parts []string
		for _, s := range p.SubjectNames() {
			for _, line := range []string{"show version", "configure terminal", "show running-config"} {
				res, outcome, err := p.Decide(s, "", d, line, now)
				if err != nil {
					parts = append(parts, s+": no login")
					break
				}
				parts = append(parts, fmt.Sprintf("%s %q: %v %s %s", s, line, outcome.Permit, outcome.Reason, res.PerLoginMFA.String()))
			}
		}
		out[d.Name] = d.Platform + " " + strings.Join(parts, "; ")
	}
	return out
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
		{"every device is on another platform", true, room(1, 20), onPlatform(room(1, 20), "cisco_iosxe"), false, false, 0},
		{"on the service: every device is on another platform", false, room(1, 20), onPlatform(room(1, 20), "cisco_iosxe"), false, false, 0},
		{"twenty devices join a scope that asks for a key touch", true, room(1, 20), inTier(room(1, 20), "core"), false, false, 0},
		{"on the service: twenty devices join a scope that asks for a key touch", false, room(1, 20), inTier(room(1, 20), "core"), false, false, 0},
		{"twenty devices leave a scope that asks for a key touch", true, inTier(room(1, 20), "core"), room(1, 20), false, false, 0},
		{"new devices alone", true, room(1, 20), cat(room(1, 20), room(21, 22)), false, false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			pol := sitePolicy
			if strings.Contains(c.name, "key touch") {
				pol = touchPolicy
			}
			rig := compareRigWith(t, c.onFile, c.old, pol)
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
			d := rig.doc(t, 2, pol, 0, c.new...)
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
			// Whatever the policy's own decisions say would be different for a device that is kept must be said: as a login that
			// stops, or as a device that works differently. Nothing may be left to "safe".
			if j.next != nil {
				kept := map[string]admission.Device{}
				for _, d := range before.Devices() {
					kept[d.Name] = d
				}
				var was, now2 []admission.Device
				for _, d := range j.next.Devices() {
					if o, ok := kept[d.Name]; ok {
						was, now2 = append(was, o), append(now2, d)
					}
				}
				a, b := whatLoginsDo(before, was, now), whatLoginsDo(j.next, now2, now)
				said := map[string]bool{}
				for _, s := range r.Stops {
					said[s.Device] = true
				}
				for _, ch := range r.Changes {
					said[ch.Device] = true
				}
				for name := range a {
					if a[name] != b[name] && !said[name] {
						t.Errorf("%s: the policy decides differently and compare says nothing:\n%s\n%s", name, a[name], b[name])
					}
				}
			}
			changing := map[string]int{"every device is on another platform": 20, "on the service: every device is on another platform": 20,
				"twenty devices join a scope that asks for a key touch": 20, "on the service: twenty devices join a scope that asks for a key touch": 20,
				"twenty devices leave a scope that asks for a key touch": 20}[c.name]
			if r.DevicesChanging != changing {
				t.Errorf("%d devices work differently, want %d: %+v", r.DevicesChanging, changing, r.Changes)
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

// The reload's judging of a service list ends the page about an address that was held for another device when the claim is undone, even
// where the list is refused for something else (judgeList's stillClaimed). Compare shares judgeList, so a list that forgets it fails here.
func TestAListOfTheServiceThatUndoesAClaimedAddressEndsThePageThoughRefused(t *testing.T) {
	rig := compareRig(t, false, atSite("room", 1, 20))
	claimed := func() float64 { return testutil.ToFloat64(rig.m.HeldAddressesClaimed) }
	devices := readdressed("room", 1, 20)
	devices[0].Addresses = atSite("room", 2, 2)[0].Addresses
	seq := int64(2)
	send := func(ds []admission.Device) {
		rig.now = rig.now.Add(time.Minute)
		rig.receive(rig.doc(t, seq, keyEdit, 0, ds...))
		seq++
	}
	send(devices)
	if claimed() != 1 {
		t.Fatalf("gauge %v: %s", claimed(), rig.out.String())
	}
	send(devices[:10])
	if claimed() != 1 {
		t.Fatalf("another fault ended the page: gauge %v: %s", claimed(), rig.out.String())
	}
	send(atSite("room", 1, 10))
	if claimed() != 0 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 {
		t.Fatalf("gauge %v with the claim undone: %s", claimed(), rig.out.String())
	}
}

// A service that went back is not trusted to have counted the changes of keys itself, and compare reads the record of that as the
// reload does: the same list of keys that is taken without the record is refused with it.
func TestCompareReadsTheRecordThatTheSequenceWentBack(t *testing.T) {
	rig := compareRig(t, false, atSite("room", 1, 20))
	p, err := readPersisted(rig.cfg.InventoryService.StateDir, []ed25519.PublicKey{rig.pub})
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	rig.now = rig.now.Add(time.Minute)
	d := rig.doc(t, 2, sitePolicy, 0, atSite("core", 1, 20)...)
	keys := []ed25519.PublicKey{rig.pub}
	if j := judgeCompare(rig.r.cfg, compareHave{old: rig.b.Policy.Load(), inForce: p}, keys, d.raw, rig.now); j.refusal != nil {
		t.Fatalf("without the record: %v", j.refusal)
	}
	if j := judgeCompare(rig.r.cfg, compareHave{old: rig.b.Policy.Load(), inForce: p, wentBack: 1}, keys, d.raw, rig.now); j.refusal == nil {
		t.Fatal("with the record that the sequence went back, the changes of keys were taken on the service's word")
	}
}

// cmpFleet is n devices with distinct addresses at one site.
func cmpFleet(n int, site string) []admission.Device {
	out := make([]admission.Device, n)
	for i := range out {
		out[i] = deviceAt(fmt.Sprintf("sw%d", i+1), netip.AddrFrom4([4]byte{10, byte((i + 1) >> 16), byte((i + 1) >> 8), byte(i + 1)}).String())
		out[i].Attributes = map[string]string{"site": site}
	}
	return out
}

// The policy is asked once for each kind of device, not once for each device: 5,000 devices that all join the same scope are two questions for
// the one subject (before and after), not 10,000. The count is what is checked, not the time.
func TestComparingAFleetAsksOncePerKindOfDevice(t *testing.T) {
	old := cmpFleet(5000, "room")
	rig := compareRigWith(t, true, old, touchPolicy)
	before := rig.b.Policy.Load()
	rig.r.cfg.MaxRemovedPercent = 100
	next := inTier(old, "core")
	d := rig.doc(t, 2, touchPolicy, 0, next...)
	j := judgeCompare(rig.r.cfg, compareHave{old: before, firstFile: true}, []ed25519.PublicKey{rig.pub}, d.raw, rig.now)
	if j.next == nil {
		t.Fatalf("not parsed: %v", j.refusal)
	}
	var names []string
	for _, dv := range next {
		names = append(names, dv.Name)
	}
	found := effectsOf(before, j.next, names, rig.now)
	if len(found.by) != 5000 {
		t.Fatalf("%d devices work differently, want 5000", len(found.by))
	}
	if found.asked > 4 {
		t.Fatalf("the policy was asked %d times for 5000 devices of one kind", found.asked)
	}
}

// Remembering the answers changes none: a fleet that differs in its platform, in an attribute a scope reads, in one that none reads and in
// being quarantined gets the same effects with the memory and without.
func TestTheMemoryOfAnswersChangesNoEffect(t *testing.T) {
	var old, next []admission.Device
	for i, d := range cmpFleet(80, "room") {
		if i%2 == 1 {
			d.Platform = "cisco_iosxe"
		}
		if i%3 == 0 {
			d.Attributes["site"] = "core"
		}
		d.Attributes["rack"] = fmt.Sprint(i % 5)
		old = append(old, d)
		e := d
		e.Attributes = map[string]string{}
		for k, v := range d.Attributes {
			e.Attributes[k] = v
		}
		if i%4 < 2 {
			e.Attributes["tier"] = "core"
		}
		if i%5 == 0 {
			e.Platform = "cisco_nxos"
		}
		next = append(next, e)
	}
	rig := compareRigWith(t, true, old, touchPolicy)
	before := rig.b.Policy.Load()
	rig.r.cfg.MaxRemovedPercent = 100
	d := rig.doc(t, 2, touchPolicy, 0, next...)
	j := judgeCompare(rig.r.cfg, compareHave{old: before, firstFile: true}, []ed25519.PublicKey{rig.pub}, d.raw, rig.now)
	if j.next == nil {
		t.Fatalf("not parsed: %v", j.refusal)
	}
	var names []string
	for _, dv := range next {
		names = append(names, dv.Name)
	}
	with := effectsWith(before, j.next, names, rig.now, false)
	without := effectsWith(before, j.next, names, rig.now, true)
	if !reflect.DeepEqual(with.by, without.by) {
		t.Fatalf("the memory changes what is found:\n%+v\n%+v", with.by, without.by)
	}
	if len(with.by) == 0 || with.asked >= without.asked {
		t.Fatalf("asked %d with the memory and %d without, %d devices found", with.asked, without.asked, len(with.by))
	}
}

// randomPolicy is a policy of four scopes, roles of other rights and sessions, three groups of people and a named person, with grants
// that carry a ceiling or a privilege level, from the seed.
func randomPolicy(rnd *rand.Rand) string {
	var b strings.Builder
	b.WriteString("platform_set: 1.4.0\nscopes:\n  - {name: s0, match: {}}\n  - {name: s1, match: {a: yes}}\n  - {name: s2, match: {b: yes}}\n  - {name: s3, match: {a: yes, b: yes}}\n")
	b.WriteString("roles:\n  - {name: r1, privilege: readonly, permit: [\"show **\"]}\n  - {name: r2, privilege: readonly, permit: [\"show **\"], max_session_age: 5m}\n" +
		"  - {name: r3, privilege: readonly, permit: [\"show **\"], deny: [\"show secret\"]}\n")
	b.WriteString("subjects:\n  - {name: g1, group: ga, token_ttl: 5m}\n  - {name: g2, group: gb, token_ttl: 5m}\n  - {name: g3, group: gc, token_ttl: 5m}\n" +
		"  - {name: n, principal: [\"user:n@example.com\"], username: nn, token_ttl: 5m}\n")
	b.WriteString("grants:\n")
	scopes, roles := []string{"s0", "s1", "s2", "s3"}, []string{"r1", "r2", "r3"}
	for _, sub := range []string{"g1", "g2", "g3", "n"} {
		for _, sc := range scopes {
			if rnd.Intn(5) < 2 {
				continue
			}
			g := fmt.Sprintf("  - {subject: %s, scope: %s, roles: [%s]", sub, sc, roles[rnd.Intn(3)])
			if sub != "g1" && rnd.Intn(5) < 2 {
				g += ", max_privilege: readonly"
			}
			switch rnd.Intn(3) {
			case 0:
				g += ", attributes: {arista_eos: [\"priv-lvl*1\"]}"
			case 1:
				g += ", attributes: {arista_eos: [\"priv-lvl*15\"]}"
			}
			b.WriteString(g + "}\n")
		}
	}
	return b.String() + cmpKeys
}

// Against the policy's own decisions asked directly, for every subject and every pair of subjects on every device, with no memory of answers
// and no leaving out of devices: whatever differs for a kept device is found by effectsOf, or the pairs were too many and it says so.
func TestEffectsFindWhateverTheRealDecisionsDoWithPairs(t *testing.T) {
	rnd := rand.New(rand.NewSource(49))
	now := time.Now()
	ran, differed, onlyPairs := 0, 0, 0
	for i := 0; i < 3000 && ran < 300; i++ {
		raw := randomPolicy(rnd)
		var old, next []admission.Device
		for j := 1; j <= 10; j++ {
			d := deviceAt(fmt.Sprintf("sw%d", j), fmt.Sprintf("10.0.0.%d", j))
			if rnd.Intn(2) == 0 {
				d.Platform = "cisco_nxos"
			}
			attrs := func() map[string]string {
				m := map[string]string{}
				for _, k := range []string{"a", "b"} {
					if rnd.Intn(2) == 0 {
						m[k] = "yes"
					}
				}
				return m
			}
			o, n := d, d
			o.Attributes, n.Attributes = attrs(), attrs()
			old, next = append(old, o), append(next, n)
		}
		po, err1 := policy.Parse([]byte(raw), policy.Env{Devices: old})
		pn, err2 := policy.Parse([]byte(raw), policy.Env{Devices: next})
		if err1 != nil || err2 != nil {
			continue
		}
		ran++
		var names []string
		for _, d := range next {
			names = append(names, d.Name)
		}
		found := effectsOf(po, pn, names, now)
		oracle := func(p *policy.Policy, d admission.Device) map[string]loginState {
			out := map[string]loginState{}
			for _, s := range pn.SubjectNames() {
				res, err := p.ResolveSubject(s, d, now)
				out[s] = stateOf(res, err)
			}
			for _, pr := range pairsOf(pn) {
				res, err := p.ResolveTogether(pr, d, now)
				out[pr[0]+"&"+pr[1]] = stateOf(res, err)
			}
			return out
		}
		for j := range old {
			a, b := oracle(po, old[j]), oracle(pn, next[j])
			if _, said := found.by[old[j].Name]; said {
				said2, pairOnly := false, true
				for k := range a {
					if (a[k].ok != b[k].ok || (a[k].ok && a[k].sig != b[k].sig)) && !strings.Contains(k, "&") {
						pairOnly = false
					}
					said2 = said2 || a[k].ok != b[k].ok || a[k].sig != b[k].sig
				}
				if said2 && pairOnly {
					onlyPairs++
				}
				continue
			}
			for k := range a {
				if a[k].ok != b[k].ok || (a[k].ok && (a[k].sig != b[k].sig || !reflect.DeepEqual(a[k].mfa, b[k].mfa))) {
					// A pair that differs only because the subjects of the pair do is said under the subjects.
					differed++
					t.Errorf("policy %d, %s: %q decides differently and effectsOf says nothing:\n%s", i, old[j].Name, k, raw)
					break
				}
			}
		}
	}
	if ran < 20 {
		t.Fatalf("only %d of the random policies load", ran)
	}
	if onlyPairs == 0 {
		t.Fatal("no random device differed for a pair alone: the search does not reach what it is for")
	}
	t.Logf("%d policies, %d devices where the decision differs and nothing was said, %d found only for a pair", ran, differed, onlyPairs)
}
