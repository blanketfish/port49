package inventory

import (
	"cmp"
	"errors"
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
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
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
	tr := d.Transport // no transport is the default one
	if tr == "" {
		tr = admission.TransportTCP
	}
	return fmt.Sprintf("%s %s %s [%s]", d.Name, strings.TrimSpace(strings.Join(a, ",")), tr, bundle.AddressList(d.Addresses))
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

// rwSource is the source that p has the device under.
func rwSource(p *Published, name string) string {
	for source, names := range p.Doc.Sources {
		if slices.Contains(names, name) {
			return source
		}
	}
	return ""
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

// kinds of loss from was to now, told apart without the product's entries.
func rwLoss(was admission.Device, now admission.Device, there bool) (out []string) {
	in := func(d admission.Device) bool { s := d.Attributes["site"]; return s == "room" || s == "core" }
	switch {
	case !there:
		return []string{"gone"}
	case len(was.Addresses) > 0 && len(now.Addresses) == 0:
		out = append(out, "gone")
	case len(was.Addresses) > 0 && in(was) && !in(now):
		out = append(out, "login")
	}
	for _, k := range []string{"tag", "site"} {
		if was.Attributes[k] != "" && now.Attributes[k] == "" {
			out = append(out, "attr")
			break
		}
	}
	return
}

type rwGone struct {
	at   time.Time
	name string
}

// TestRandomEditsKeepEveryDeviceWholeOrWaiting makes random edits to two sources over seven rounds each (removals, other sites, lost tags,
// other addresses and transports, swaps, moves, no address, an address taken, a device back as it was, a restart, a source that is down, an
// edit between the list and its approval), syncs, and approves the whole list or a part. After each sync and each approval it checks that:
// whatever waits is as it was, whole, and is on the list once; whatever is said approved or allowed is in force as the source gives it, and
// nothing that was not named; every lost login, removal and attribute in force is in the answer, and an approved one in its entry with its
// reason; nothing that waits counts for the hour; no more than the limit goes in an hour without anybody; no more than three connection
// changes go unasked; and port49d takes every list. It runs the seeds 1 to 50 and prints the seed and the steps of a failing run. Others:
//
//	P49_RANDOM_RUNS=500 P49_RANDOM_FIRST=51 go test -count=1 -run '^TestRandomEdits' ./internal/inventory
func TestRandomEditsKeepEveryDeviceWholeOrWaiting(t *testing.T) {
	runs, first := 50, int64(1)
	if n, _ := strconv.Atoi(os.Getenv("P49_RANDOM_RUNS")); n > 0 {
		runs = n
	}
	if n, _ := strconv.Atoi(os.Getenv("P49_RANDOM_FIRST")); n > 0 {
		first = int64(n)
	}
	kinds, example, seen := map[string]int{}, map[string]string{}, map[string]int{}
	for seed := first; seed < first+int64(runs); seed++ {
		rng := rand.New(rand.NewSource(seed))
		size := []int{8, 20, 40}[rng.Intn(3)]
		r := newRW(t, size)
		log := []string{fmt.Sprintf("seed %d, %d devices", seed, size)}
		report := func(kind, text string) {
			kinds[kind]++
			if example[kind] == "" {
				example[kind] = strings.Join(append(slices.Clone(log), "=> "+text), "\n      ")
			}
		}
		passed := map[string][]rwGone{}
		biggest := map[string][]rwGone{} // name unused; size in name
		orig := map[string]admission.Device{}
		for _, d := range r.src.inv.Devices {
			orig[d.Name] = d
		}
		shownBy := map[string]Result{}
		var last Result
		check := func(what string, prev *Published, res Result, approving string) {
			cur := r.s.Current()
			if res.HeldID != "" {
				shownBy[res.HeldID] = res
			}
			was, now, given := devicesByName(prev.Inv), devicesByName(cur.Inv), rwGiven(r)
			srcOf := map[string]string{}
			for s, names := range prev.Doc.Sources {
				for _, n := range names {
					srcOf[n] = s
				}
				biggest[s] = append(biggest[s], rwGone{r.now, fmt.Sprint(len(names))})
			}
			entry := map[string]HeldRemoval{}
			for _, e := range res.HeldRemovals {
				entry[e.Device] = e
			}
			text := strings.Join(res.NoAccess, " ") + " " + res.Summary + " " + strings.Join(res.LostDevices, " ") + " " + fmt.Sprint(res.Changes)
			for name, w := range was {
				n, there := now[name]
				l := rwLoss(w, n, there)
				if len(l) == 0 {
					continue
				}
				seen["loss in force after "+what]++
				if _, waits := entry[name]; waits {
					report(what+": waits and has lost something", name)
				}
				if approving == "" {
					if (l[0] == "login" || l[0] == "gone") && !strings.Contains(text, name) {
						report(what+": lost "+l[0]+" and nothing says it", name+" "+text)
					}
					for _, k := range l {
						key := srcOf[name] + map[bool]string{true: "/attr", false: "/gone"}[k == "attr"]
						passed[key] = append(passed[key], rwGone{r.now, name})
					}
				} else {
					var e *HeldRemoval
					for _, x := range shownBy[approving].HeldRemovals {
						if x.Device == name {
							e = &x
						}
					}
					if e == nil {
						report(what+": lost "+l[0]+" by an approval whose list did not have it", name)
						continue
					}
					for _, k := range l {
						if k == "attr" && !e.Has(AttributeLost) || k != "attr" && e.FirstRemoval() == "" {
							report(what+": the approved entry did not say "+k, fmt.Sprintf("%s %v", name, e.Reasons))
						}
					}
				}
			}
			// What the first test of this file checked alone: what waits is as it was, whatever is allowed or approved is in force as given.
			if r.src.err == nil && r.b.err == nil {
				for _, p := range rwCheck(r, was, res) {
					report(what+": "+rwKind(p), p)
				}
			}
			// what waits says every loss
			if r.src.err == nil && r.b.err == nil {
				for _, name := range append(rwChangeNames(res.Held), rwNames(res.HeldRemovals)...) {
					w, known := was[name]
					if !known {
						continue
					}
					g, there := given[name]
					if !there && len(r.src.inv.Devices) == 0 && rwSource(prev, name) == r.src.Name() && rwSource(cur, name) == r.src.Name() &&
						rwSay(devicesByName(cur.Inv)[name]) == rwSay(w) {
						continue // the first source answers with no device: what no other source gives stays as it was, so nothing is lost to say
					}
					for _, k := range rwLoss(w, g, there) {
						e, ok := entry[name]
						if !ok || k == "attr" && !e.Has(AttributeLost) || k != "attr" && e.FirstRemoval() == "" {
							report(what+": waits and hides "+k, fmt.Sprintf("%s: %s", name, rwWaits(res)))
						}
						seen["waiting with a loss"]++
						if e.Note == NoteChange {
							seen["note change"]++
							if e.Held == "" || e.Change == "" && !strings.Contains(e.Held, "→") {
								report("note change without words", fmt.Sprintf("held %q change %q was %s given %s", e.Held, e.Change, rwSay(w), rwSay(g)))
							}
						}
					}
				}
			}
			// never two rows, never counted
			c := map[string]int{}
			for _, n := range append(rwChangeNames(res.Held), rwNames(res.HeldRemovals)...) {
				if c[n]++; c[n] > 1 {
					report(what+": twice on the list", n+": "+rwWaits(res))
				}
			}
			for _, g := range r.s.changes.Gone {
				if _, waits := entry[g.Device]; waits && g.At.Equal(r.now) {
					report(what+": waits and is counted for the hour", g.Device)
				}
			}
			for _, x := range r.s.changes.Changed {
				if c[x.Device] > 0 && x.At.Equal(r.now) {
					report(what+": change waits and is counted for the hour", x.Device)
				}
			}
			// no more than the limit without anybody
			for key, list := range passed {
				src := strings.Split(key, "/")[0]
				names, top := map[string]bool{}, 0
				for _, g := range list {
					if r.now.Sub(g.at) < time.Hour {
						names[g.name] = true
					}
				}
				for _, g := range biggest[src] {
					if n, _ := strconv.Atoi(g.name); r.now.Sub(g.at) < 61*time.Minute {
						top = max(top, n)
					}
				}
				if len(names)*100 > top*10 && len(names) > 1 {
					report(what+": more than the limit in an hour without anybody: "+key, fmt.Sprintf("%d of %d: %v", len(names), top, slices.Sorted(maps.Keys(names))))
				}
			}
			if approving == "" { // a device that another source gives now passes without anyone only if its connection is the same and nothing is lost
				was := devicesByName(prev.Inv)
				for _, d := range cur.Inv.Devices {
					w, ok := was[d.Name]
					if !ok || rwSource(prev, d.Name) == rwSource(cur, d.Name) {
						continue
					}
					if bundle.AddressList(w.Addresses) != bundle.AddressList(d.Addresses) || cmp.Or(w.Transport, admission.TransportTCP) != cmp.Or(d.Transport, admission.TransportTCP) {
						report("moved to another source with another connection, and nobody was asked", rwSay(w)+" -> "+rwSay(d))
					}
					if len(rwLoss(w, d, true)) > 0 {
						report("moved to another source with a loss, and nobody was asked", rwSay(w)+" -> "+rwSay(d))
					}
				}
			}
			if n := rwConn(t, prev.Inv, cur.Inv, r.now); approving == "" && n > 3 {
				report("more than 3 connection changes without anyone", fmt.Sprint(n))
			}
			if err := rwTakes(t, rwPolicy, prev, cur, r.now); err != nil && !strings.Contains(err.Error(), "no device") {
				report(what+": port49d refuses", err.Error())
			}
			last = res
		}
		for round := 0; round < 7 && len(r.src.inv.Devices) > 1; round++ {
			a, b := []admission.Device{}, []admission.Device{}
			for _, d := range r.src.inv.Devices {
				a = append(a, rwClone(d))
			}
			for _, d := range r.b.inv.Devices {
				b = append(b, rwClone(d))
			}
			for k := rng.Intn(6); k > 0 && len(a) > 4; k-- {
				i := rng.Intn(len(a))
				d := &a[i]
				j := rng.Intn(len(a))
				switch rng.Intn(13) {
				case 0:
					log = append(log, "remove "+d.Name)
					a = slices.Delete(a, i, i+1)
				case 1, 2:
					d.Attributes["site"] = []string{"room", "core", "lab", ""}[rng.Intn(4)]
					log = append(log, d.Name+" site "+d.Attributes["site"])
				case 3:
					delete(d.Attributes, "tag")
					log = append(log, d.Name+" loses tag")
				case 4, 5:
					d.Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 9, byte(rng.Intn(200)), byte(rng.Intn(200) + 1)})}
					log = append(log, d.Name+" address "+bundle.AddressList(d.Addresses))
				case 6:
					d.Addresses, a[j].Addresses = a[j].Addresses, d.Addresses
					log = append(log, "swap "+d.Name+" and "+a[j].Name)
				case 7:
					log = append(log, "move "+d.Name)
					b = append(b, *d)
					a = slices.Delete(a, i, i+1)
				case 8:
					d.Addresses = nil
					log = append(log, d.Name+" no address")
				case 9:
					if j != i {
						d.Addresses = a[j].Addresses
						log = append(log, d.Name+" takes the address of "+a[j].Name+", which goes")
						a = slices.Delete(a, j, j+1)
					}
				case 10:
					if d.Transport == admission.TransportTLS {
						d.Transport = ""
					} else {
						d.Transport = admission.TransportTLS
					}
					log = append(log, d.Name+" transport "+string(d.Transport))
				case 11: // three devices go back to what they were
					used := map[netip.Addr]string{}
					for _, x := range append(slices.Clone(a), b...) {
						for _, ip := range x.Addresses {
							used[ip] = x.Name
						}
					}
					o, ok := orig[d.Name]
					if ok && (used[o.Addresses[0]] == "" || used[o.Addresses[0]] == d.Name) {
						*d = rwClone(o)
						log = append(log, d.Name+" back as it was")
					}
				case 12:
					if len(a) > 0 && len(b) > 1 {
						log = append(log, "move back "+b[1].Name)
						a = append(a, b[1])
						b = slices.Delete(b, 1, 2)
					}
				}
			}
			// Sometimes every device moves, and the first source answers with none. A second source that is new comes with a restart, one that was there before comes without.
			all := len(a) > 1 && rng.Intn(8) == 0
			if all {
				for i := range a {
					if rng.Intn(5) == 0 {
						a[i].Addresses = addrOf(i, byte(40+rng.Intn(100)))
					}
				}
				b, a = append(b, a...), nil
				log = append(log, "all move to b")
			}
			r.src.inv, r.b.inv = admission.Inventory{Devices: a}, admission.Inventory{Devices: b}
			r.later([]time.Duration{time.Minute, 20 * time.Minute, 2 * time.Hour}[rng.Intn(3)])
			if rng.Intn(6) == 0 || all && rng.Intn(2) == 0 {
				src := r.s.Sources
				r.restart(t)
				r.s.Sources = src
				log = append(log, "restart")
			}
			r.src.err, r.b.err = nil, nil
			switch rng.Intn(8) {
			case 0:
				r.src.err = errors.New("down")
				log = append(log, "a is down")
			case 1:
				r.b.err = errors.New("down")
				log = append(log, "b is down")
			}
			prev := r.s.Current()
			res := r.sync(t)
			log = append(log, "sync: "+string(res.Outcome)+" "+rwWaits(res))
			seen[fmt.Sprint("sync ", res.Outcome)]++
			if res.Outcome != OutcomePublished && res.Outcome != OutcomeUnchanged {
				continue
			}
			check("sync", prev, res, "")
			if res.HeldID != "" && r.src.err == nil && r.b.err == nil { // the same list again: the same ID
				prevAgain := r.s.Current()
				r.later(time.Minute)
				again := r.sync(t)
				log = append(log, "sync again: "+rwWaits(again))
				if again.HeldID != res.HeldID && again.Outcome != OutcomeFailed && again.Outcome != OutcomeRefused {
					report("the ID changes by itself", res.HeldID+" "+again.HeldID)
				}
				if again.Outcome == OutcomePublished || again.Outcome == OutcomeUnchanged {
					check("sync again", prevAgain, again, "")
					res = again
				}
			}
			if last.HeldID == "" || rng.Intn(2) == 0 {
				continue
			}
			var names []string
			if rng.Intn(2) == 0 {
				for _, n := range r.s.changes.Held {
					if rng.Intn(2) == 0 {
						names = append(names, n)
					}
				}
			}
			// sometimes an edit between the list and the approval
			edited := false
			if rng.Intn(3) == 0 && len(r.src.inv.Devices) > 0 {
				edited = true
				d := &r.src.inv.Devices[rng.Intn(len(r.src.inv.Devices))]
				c := rwClone(*d)
				c.Attributes["site"] = "lab"
				*d = c
				log = append(log, "before the approval "+d.Name+" site lab")
			}
			r.later(time.Minute)
			prev = r.s.Current()
			id := last.HeldID
			done := r.allow(t, id, names...)
			log = append(log, fmt.Sprintf("approve %v: %s %s waits %s", names, done.Outcome, done.Approval, rwWaits(done)))
			seen["approval "+string(done.Outcome)+" "+string(done.Approval)]++
			// With both sources answering, an approval has one reason to fail: the first source has no device any more, and the list has more than
			// moves out of it.
			onlyMoves := len(last.Held) == 0 && !slices.ContainsFunc(last.HeldRemovals, func(e HeldRemoval) bool { return e.To == "" })
			if done.Outcome == OutcomeFailed && r.src.err == nil && r.b.err == nil && (len(r.src.inv.Devices) > 0 || onlyMoves) {
				report("an approval failed with both sources answering", done.Reason)
			}
			if done.Outcome == OutcomePublished || done.Outcome == OutcomeUnchanged {
				check("approval", prev, done, id)
				if len(names) == 0 && !edited && r.src.err == nil && r.b.err == nil && done.HeldID != "" {
					report("one approval of the whole list is not enough", rwWaits(done))
				}
				for _, e := range done.ApprovedRemovals {
					if len(names) > 0 && !slices.Contains(names, e.Device) {
						report("approved one that was not named", e.Device)
					}
				}
			}
		}
		// After a full move, devices are taken out of the new source: none of them comes back from what the first source gave before.
		for n := 0; n < 3 && len(r.src.inv.Devices) == 0 && len(r.b.inv.Devices) > 2; n++ {
			r.src.err, r.b.err = nil, nil
			gone := r.b.inv.Devices[rng.Intn(len(r.b.inv.Devices))].Name
			r.b.inv = admission.Inventory{Devices: slices.DeleteFunc(slices.Clone(r.b.inv.Devices), func(d admission.Device) bool { return d.Name == gone })}
			log = append(log, "after the move, remove "+gone+" from b")
			r.later(2 * time.Hour)
			prev := r.s.Current()
			res := r.sync(t)
			log = append(log, "sync: "+string(res.Outcome)+" "+rwWaits(res))
			if res.Outcome != OutcomePublished && res.Outcome != OutcomeUnchanged || rwSource(prev, gone) != r.b.Name() {
				continue
			}
			seen["removed after a full move"]++
			if r.inForce(gone) && !slices.ContainsFunc(res.HeldRemovals, func(e HeldRemoval) bool { return e.Device == gone && e.To == "" && e.Source == r.b.Name() }) {
				report("removed from its new source, and it stays without a removal that waits", gone)
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(kinds)) {
		t.Errorf("%d times: %s\n      %s", kinds[k], k, example[k])
	}
	t.Logf("%d runs from seed %d, reached %v", runs, first, seen)
}
