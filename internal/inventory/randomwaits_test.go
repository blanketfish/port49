package inventory

import (
	"fmt"
	"maps"
	"math/rand"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
)

// rwPolicy: room and core have a login, lab has none; keys by site, else by address; 192.0.2.0/24 without a site has no key.
const rwPolicy = `
platform_set: 1.4.0
scopes:
  - {name: rooms, match: {site: room}, on_missing: exclude}
  - {name: cores, match: {site: core}, on_missing: exclude}
  - {name: tagged, match: {tag: t}, on_missing: exclude}
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, identity: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants:
  - {subject: s, scope: rooms, roles: [r]}
  - {subject: s, scope: cores, roles: [r]}
keys:
  room: {current: {version: 1, secret_ref: "file:/k/room"}}
  core: {current: {version: 1, secret_ref: "file:/k/core"}}
  net10: {current: {version: 1, secret_ref: "file:/k/net10"}}
key_groups:
  - {match: {attributes: {site: room}}, key_ref: room}
  - {match: {attributes: {site: core}}, key_ref: core}
  - {match: {cidr: 10.0.0.0/8}, key_ref: net10}
`

func rwSyncRig(t *testing.T, inv admission.Inventory) *holdRig {
	rig := &holdRig{syncRig: newSyncRig(t, rwPolicy, inv), now: time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)}
	rig.s.Now = func() time.Time { return rig.now }
	rig.sync(t)
	rig.later(2 * time.Hour)
	return rig
}

// rwTakes is whether port49d takes the list cur after prev.
func rwTakes(t *testing.T, pol string, prev, cur *Published, now time.Time) error {
	p, err := bundle.Parse([]byte(pol), prev.Inv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := bundle.Parse([]byte(pol), cur.Inv, policy.Env{})
	return bundle.CheckFrom(p, c, 10, "fix the source of truth", cur.Doc.ApprovedSince(prev.Doc.PublishedAt), now)
}

func rwDev(i int) admission.Device {
	d := devices(1).Devices[0]
	d.Name = fmt.Sprintf("d-%02d", i)
	d.Attributes = map[string]string{"site": "room", "tag": "t"}
	d.Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})}
	return d
}

func rwSay(d admission.Device) string {
	var a []string
	for _, k := range []string{"site", "tag", "rack"} {
		if v := d.Attributes[k]; v != "" {
			a = append(a, k+"="+v)
		}
	}
	return fmt.Sprintf("%s %s %s [%s]", d.Name, strings.TrimSpace(strings.Join(a, ",")), d.Transport, bundle.AddressList(d.Addresses))
}

func rwWaits(res Result) string {
	var out []string
	for _, r := range res.HeldRemovals {
		out = append(out, fmt.Sprintf("%s(%s;%s)", r.Device, strings.Join(r.Reasons, "+"), r.Note))
	}
	for _, c := range res.Held {
		out = append(out, c.Device+"(change "+c.Text()+")")
	}
	return strings.Join(out, " ")
}

type rwRig struct {
	*unreadRig
	base []admission.Device
}

func newRW(t *testing.T, n int) *rwRig {
	var inv admission.Inventory
	for i := 0; i < n; i++ {
		inv.Devices = append(inv.Devices, rwDev(i))
	}
	h := rwSyncRig(t, inv)
	b := rwDev(90)
	u := &unreadRig{holdRig: h, b: &memSource{name: "b", inv: admission.Inventory{Devices: []admission.Device{b}}}}
	h.s.Sources = append(h.s.Sources, u.b)
	h.sync(t)
	h.later(2 * time.Hour)
	return &rwRig{unreadRig: u, base: inv.Devices}
}

func rwClone(d admission.Device) admission.Device {
	m := map[string]string{}
	for k, v := range d.Attributes {
		m[k] = v
	}
	d.Attributes, d.Addresses = m, slices.Clone(d.Addresses)
	return d
}

func rwGiven(r *rwRig) map[string]admission.Device {
	out := map[string]admission.Device{}
	for _, d := range slices.Concat(r.src.inv.Devices, r.b.inv.Devices) {
		out[d.Name] = d
	}
	return out
}

// problems of a result against the lists before it.
func rwCheck(r *rwRig, was map[string]admission.Device, res Result) (out []string) {
	bad := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if res.Outcome != OutcomePublished && res.Outcome != OutcomeUnchanged {
		bad("outcome %s %s", res.Outcome, res.Reason)
		return
	}
	now, given := devicesByName(r.s.Current().Inv), rwGiven(r)
	waits := map[string]int{}
	for _, e := range res.HeldRemovals {
		waits[e.Device]++
		if rwSay(now[e.Device]) != rwSay(was[e.Device]) {
			bad("entry %s waits and is not as it was: %s, was %s", e.Device, rwSay(now[e.Device]), rwSay(was[e.Device]))
		}
	}
	for _, c := range res.Held {
		waits[c.Device]++
		n, w, g := now[c.Device], was[c.Device], given[c.Device]
		if rwSay(n) != rwSay(w) && rwSay(n) != rwSay(g) && rwLost(w, n) {
			bad("change waits, and a part with a loss is in force: %s was %s given %s", rwSay(n), rwSay(w), rwSay(g))
		}
	}
	for d, n := range waits {
		if n > 1 {
			bad("%s waits %d times", d, n)
		}
	}
	for _, c := range res.Allowed {
		if rwSay(now[c.Device]) != rwSay(given[c.Device]) || waits[c.Device] > 0 {
			bad("allowed %s, in force %s, given %s", c.Device, rwSay(now[c.Device]), rwSay(given[c.Device]))
		}
	}
	for _, e := range res.ApprovedRemovals {
		if rwSay(now[e.Device]) != rwSay(given[e.Device]) || waits[e.Device] > 0 {
			bad("approved %s, in force %s, given %s", e.Device, rwSay(now[e.Device]), rwSay(given[e.Device]))
		}
	}
	for name, d := range given {
		if _, known := was[name]; known && waits[name] == 0 && rwSay(now[name]) != rwSay(d) {
			bad("%s waits nowhere, in force %s, given %s", name, rwSay(now[name]), rwSay(d))
		}
	}
	return
}

func rwLost(was, now admission.Device) bool {
	in := func(d admission.Device) bool { s := d.Attributes["site"]; return s == "room" || s == "core" }
	return in(was) && !in(now) || was.Attributes["tag"] != "" && now.Attributes["tag"] == ""
}

func rwConn(t *testing.T, was, now admission.Inventory, at time.Time) int {
	p, err := bundle.Parse([]byte(rwPolicy), was, policy.Env{})
	if err != nil {
		return 0
	}
	n, _ := bundle.Parse([]byte(rwPolicy), now, policy.Env{})
	return len(bundle.ConnectionChanges(p, n, at))
}

// TestRandomEditsKeepEveryDeviceWholeOrWaiting makes random edits to two sources over three rounds each, then syncs, syncs again, approves a
// part and then the rest. Whatever a sync says waits is as it was, whatever it says is allowed or approved is in force as the source gives
// it, nothing is approved that was not named, no more than three connection changes go through unasked, and port49d takes every list.
// It runs the seeds 1 to 50. To run others: P49_RANDOM_RUNS=500 P49_RANDOM_FIRST=51 go test -run '^TestRandomEdits' ./internal/inventory
func TestRandomEditsKeepEveryDeviceWholeOrWaiting(t *testing.T) {
	runs, first := 50, int64(1)
	if n, err := strconv.Atoi(os.Getenv("P49_RANDOM_RUNS")); err == nil && n > 0 {
		runs = n
	}
	if n, err := strconv.Atoi(os.Getenv("P49_RANDOM_FIRST")); err == nil && n > 0 {
		first = int64(n)
	}
	kinds := map[string]int{}
	example := map[string]string{}
	for seed := first; seed < first+int64(runs); seed++ {
		rng := rand.New(rand.NewSource(seed))
		size := []int{8, 20, 40}[rng.Intn(3)]
		r := newRW(t, size)
		log := []string{fmt.Sprintf("seed %d, %d devices", seed, size)}
		report := func(kind string, text string) {
			kinds[kind]++
			if example[kind] == "" {
				example[kind] = strings.Join(append(slices.Clone(log), "=> "+text), "\n      ")
			}
		}
		for round := 0; round < 3; round++ {
			// edits
			a, b := []admission.Device{}, []admission.Device{}
			for _, d := range r.src.inv.Devices {
				a = append(a, rwClone(d))
			}
			for _, d := range r.b.inv.Devices {
				b = append(b, rwClone(d))
			}
			for k := 1 + rng.Intn(6); k > 0 && len(a) > 3; k-- {
				i := rng.Intn(len(a))
				d := &a[i]
				switch what := rng.Intn(9); what {
				case 0:
					log = append(log, "remove "+d.Name)
					a = slices.Delete(a, i, i+1)
				case 1:
					d.Attributes["site"] = []string{"room", "core", "lab", ""}[rng.Intn(4)]
					log = append(log, d.Name+" site "+d.Attributes["site"])
				case 2:
					delete(d.Attributes, "tag")
					log = append(log, d.Name+" loses tag")
				case 3:
					d.Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 9, byte(rng.Intn(200)), byte(rng.Intn(200) + 1)})}
					log = append(log, d.Name+" address "+bundle.AddressList(d.Addresses))
				case 4:
					j := rng.Intn(len(a))
					d.Addresses, a[j].Addresses = a[j].Addresses, d.Addresses
					log = append(log, "swap "+d.Name+" and "+a[j].Name)
				case 5:
					log = append(log, "move "+d.Name)
					b = append(b, *d)
					a = slices.Delete(a, i, i+1)
				case 6:
					d.Addresses = nil
					log = append(log, d.Name+" no address")
				case 7:
					j := rng.Intn(len(a))
					if j != i {
						d.Addresses = a[j].Addresses
						log = append(log, d.Name+" takes the address of "+a[j].Name+", which goes")
						a = slices.Delete(a, j, j+1)
					}
				case 8:
					old := d.Name
					d.Name = fmt.Sprintf("n-%d-%d-%d", seed, round, k)
					log = append(log, "rename "+old+" to "+d.Name)
				}
			}
			r.src.inv, r.b.inv = admission.Inventory{Devices: a}, admission.Inventory{Devices: b}
			r.later([]time.Duration{time.Minute, 20 * time.Minute, 2 * time.Hour}[rng.Intn(3)])
			prev := r.s.Current()
			res := r.sync(t)
			log = append(log, "sync: "+rwWaits(res))
			for _, p := range rwCheck(r, devicesByName(prev.Inv), res) {
				report("sync: "+rwKind(p), p)
			}
			if res.Outcome == OutcomeRefused || res.Outcome == OutcomeFailed {
				break
			}
			if err := rwTakes(t, rwPolicy, prev, r.s.Current(), r.now); err != nil {
				report("port49d refuses", err.Error())
			}
			if n := rwConn(t, prev.Inv, r.s.Current().Inv, r.now); n > 3 {
				report("more than 3 connection changes without anyone", fmt.Sprint(n))
			}
			if res.HeldID == "" {
				continue
			}
			prev = r.s.Current()
			r.later(time.Minute)
			same := r.sync(t)
			if same.HeldID != res.HeldID {
				log = append(log, "sync again: "+rwWaits(same))
				report("the ID changes by itself", res.HeldID+" "+same.HeldID)
			}
			prev = r.s.Current()
			r.later(time.Minute)
			if names := slices.Collect(func(y func(string) bool) {
				for _, n := range r.s.changes.Held {
					if rng.Intn(2) == 0 && !y(n) {
						return
					}
				}
			}); rng.Intn(3) == 0 && len(names) > 0 {
				part := r.allow(t, same.HeldID, names...)
				log = append(log, fmt.Sprintf("approve %v: %s waits %s", names, part.Approval, rwWaits(part)))
				for _, p := range rwCheck(r, devicesByName(prev.Inv), part) {
					report("part: "+rwKind(p), p)
				}
				for _, e := range slices.Concat(part.ApprovedRemovals) {
					if !slices.Contains(names, e.Device) {
						report("part: approved one that was not named", e.Device)
					}
				}
				for _, c := range part.Allowed {
					if !slices.Contains(names, c.Device) {
						report("part: allowed one that was not named", c.Device)
					}
				}
				prev = r.s.Current()
				if same = part; same.HeldID == "" {
					continue
				}
			}
			done := r.allow(t, same.HeldID)
			log = append(log, "approve: "+done.Approval+" waits "+rwWaits(done))
			for _, p := range rwCheck(r, devicesByName(prev.Inv), done) {
				report("approval: "+rwKind(p), p)
			}
			if done.HeldID != "" {
				report("one approval of the whole list is not enough", rwWaits(done))
			}
			if err := rwTakes(t, rwPolicy, prev, r.s.Current(), r.now); err != nil {
				report("port49d refuses an approval", err.Error())
			}
			for i := 0; i < 5 && done.HeldID != ""; i++ {
				r.later(time.Minute)
				done = r.allow(t, done.HeldID)
				log = append(log, "approve again: "+rwWaits(done))
				if i == 4 && done.HeldID != "" {
					report("five more approvals are not enough", rwWaits(done))
				}
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(kinds)) {
		t.Errorf("%d times: %s\n      %s", kinds[k], k, example[k])
	}
}

func rwKind(p string) string {
	f := strings.Fields(p)
	if f[0] == "outcome" {
		return "outcome " + f[1]
	}
	var out []string
	for _, w := range f {
		if strings.HasPrefix(w, "d-") || strings.HasPrefix(w, "n-") {
			w = "X"
		}
		out = append(out, strings.TrimSuffix(w, ","))
	}
	return strings.Join(out[:min(4, len(out))], " ")
}
