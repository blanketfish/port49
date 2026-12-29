package keystatus

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/advice"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/keyuse"
	"github.com/blanketfish/port49/internal/printsafe"
	"github.com/blanketfish/port49/internal/store"
)

// The limits Count judges the stored records by.
const (
	// Silent is how old a port49d's own record may be before it counts as silent.
	Silent = 2 * time.Minute
	// Ahead is how far ahead of the broker's clock a time may be.
	Ahead = time.Minute
	// Lag is how long a port49d may hold a later use that it has not written:
	// an entry is written again every RefreshEvery, the port49d may be silent
	// for Silent before anyone knows, and its clock may be Ahead off.
	Lag = keyuse.RefreshEvery + Silent + Ahead
	// Skew is how far two port49d clocks may differ, and so how close two times
	// of two servers must be before their order is not known.
	Skew = Silent + Ahead
	// KeepUses is how long a device's use is kept.
	KeepUses = keyuse.Forget
	// KeepReporters is how long a silent port49d keeps counting.
	KeepReporters = 7 * 24 * time.Hour
	// unknownFor is how long a use by a device the inventory lacks, or has under
	// another key, blocks; and how long an old use blocks after the new key was seen.
	unknownFor = 24 * time.Hour
	// shownBlockers is how many devices that block a version are named in its sentence.
	shownBlockers = 5
)

// Input is what Count judges: the inventory and policy in force, and the
// records that the port49d servers stored.
type Input struct {
	Devices   []Device // those with a key; Refused as in the log form
	TLS       int
	Keys      []Key
	Uses      []store.KeyUse
	Reporters []store.KeyReporter
	Now       time.Time
	// OneRegion says the broker sees only its own region's port49d servers.
	OneRegion bool
	// InMemory says the records live in port49d's memory, not in etcd.
	InMemory bool

	started map[string]time.Time // when each port49d that reports started; Count fills it
}

type keyInfo struct {
	ref     string
	current int
	vers    map[int]Version
}

// state is a version's role: current, next (accepted, above current, with no
// last day) or old (every other declared version, whatever its number).
func (k *keyInfo) state(n int) string {
	v, ok := k.vers[n]
	if !ok {
		return ""
	}
	switch {
	case n == k.current:
		return "current"
	case v.State == "accept" && n > k.current && v.RetireAt.IsZero():
		return "next"
	}
	return "old"
}

// placed is where one device stands.
type placed struct {
	d      Device
	state  string // current, next, old, not_seen, refused
	use    *store.KeyUse
	holds  []int // the old versions that block
	blocks map[int]block
	reason string
	// waived is, for each old version, the old use that was let go only because it
	// is a day old (decision 83): the answer says to check the device first.
	waived map[int]string
	// unseen is the device's addresses that have never sent anything, when
	// another address has.
	unseen []string
}

// block is the old use that blocks a version for a device.
type block struct {
	use  store.KeyUse
	line string // the sentence that says it
	why  int
}

// stillUses says the device still uses the version: it has no new use that
// settles the old one. The others have changed, and port49 waits to be sure.
func (b block) stillUses() bool {
	return b.why == whyNoNew || b.why == whyStillOld || b.why == whyAddress
}

// Count works out how far each shared key's rotation is. It is pure. A device
// needs positive proof to count as moved on: a missing record is "not seen",
// never "done". The rule for what blocks an old version is decision 83's.
func Count(in Input) api.KeyStatus {
	out := api.KeyStatus{
		At: in.Now, Keys: []api.KeyProgress{}, Devices: []api.KeyDevice{}, Servers: []api.KeyServer{},
		Problems: []string{}, TLSDevices: in.TLS, OneRegion: in.OneRegion, InMemory: in.InMemory,
	}
	running := servers(&in, &out)
	in.started = map[string]time.Time{}
	for _, r := range in.Reporters {
		in.started[r.Server] = r.Started
	}
	if in.OneRegion {
		out.Problems = append(out.Problems,
			"This broker sees only its own region. Ask a broker in each region, or give this command the logs of all regions.")
	}
	ok := len(out.Problems) == 0

	keys := map[string]*keyInfo{}
	var refs []string
	addKey := func(ref string) *keyInfo {
		if k := keys[ref]; k != nil {
			return k
		}
		k := &keyInfo{ref: ref, vers: map[int]Version{}}
		keys[ref] = k
		refs = append(refs, ref)
		return k
	}
	for _, k := range in.Keys {
		ki := addKey(k.Ref)
		for _, v := range k.Versions {
			ki.vers[v.Number] = v
			if v.State == "current" {
				ki.current = v.Number
			}
		}
	}

	byDevice := map[string][]store.KeyUse{}
	for _, u := range in.Uses {
		byDevice[u.Device] = append(byDevice[u.Device], u)
	}
	inventory := map[string]string{} // device name -> its key_ref
	for _, d := range in.Devices {
		inventory[d.Name] = d.KeyRef
		addKey(d.KeyRef)
	}

	perKey := map[string][]placed{}
	for _, d := range in.Devices {
		perKey[d.KeyRef] = append(perKey[d.KeyRef], place(in, keys[d.KeyRef], d, byDevice[d.Name]))
	}
	unknown := unknownDevices(in, keys, inventory)

	slices.Sort(refs)
	for _, ref := range refs {
		out.Keys = append(out.Keys, progress(in, keys[ref], perKey[ref], unknown[ref], ok, running, &out))
	}
	for _, list := range unknown {
		for _, u := range list {
			at := u.use.At
			state, reason := "not_in_inventory", ""
			if u.other != "" {
				reason = u.line
			}
			out.Devices = append(out.Devices, api.KeyDevice{Device: u.use.Device, KeyRef: u.use.KeyRef, Version: u.use.Version,
				State: state, LastUsed: &at, Server: u.use.Server, Reason: reason})
		}
	}
	slices.SortFunc(out.Devices, func(a, b api.KeyDevice) int {
		return cmp.Or(cmp.Compare(a.Device, b.Device), cmp.Compare(a.KeyRef, b.KeyRef))
	})
	return out
}

// servers fills out.Servers and the problems that are about them, and says
// which port49d servers are reporting.
func servers(in *Input, out *api.KeyStatus) []string {
	rs := slices.Clone(in.Reporters)
	slices.SortFunc(rs, func(a, b store.KeyReporter) int { return cmp.Compare(a.Server, b.Server) })
	var problems []string
	var last *store.KeyReporter
	var running []string
	known := map[string]bool{}
	for i, r := range rs {
		age := in.Now.Sub(r.At)
		if age > KeepReporters {
			continue
		}
		known[r.Server] = true
		if last == nil || r.At.After(last.At) {
			last = &rs[i]
		}
		s := api.KeyServer{Name: r.Server, Started: r.Started, LastReport: r.At}
		name := printsafe.Line(r.Server, 80)
		switch {
		case r.At.After(in.Now.Add(Ahead)):
			s.State = "clock_ahead"
			problems = append(problems, fmt.Sprintf("%s has a clock that is %s ahead. Set it right.", onServer(name), span(-age)))
		case r.Stopped:
			s.State = "stopped"
		case age > Silent:
			s.State = "silent"
			problems = append(problems, fmt.Sprintf("%s last reported %s ago. Start it, or check that it reaches etcd. "+
				"If you removed it for good, it stops counting 7 days after that report.", onServer(name), span(age)))
		default:
			s.State = "reporting"
			running = append(running, name)
		}
		if !r.Doubled.IsZero() && in.Now.Sub(r.Doubled) <= unknownFor {
			problems = append(problems, fmt.Sprintf("Two port49d servers use the name %s, so port49 can't tell them apart. "+
				"Give each its own hostname, then restart them "+advice.StoreFirst+". port49 is sure again a day after that.", name))
		}
		out.Servers = append(out.Servers, s)
	}
	// A server with uses in the last 7 days and no record of its own can't be told to be running.
	missing := map[string]bool{}
	for _, u := range in.Uses {
		if !known[u.Server] && in.Now.Sub(u.At) <= KeepReporters && !u.At.After(in.Now.Add(Ahead)) {
			missing[u.Server] = true
		}
	}
	var absent []string
	for name := range missing {
		if len(known) > 0 { // with no record at all, "No port49d has reported yet" says it
			absent = append(absent, name)
		}
	}
	slices.Sort(absent)
	for _, name := range absent {
		problems = append(problems, fmt.Sprintf("%s has stored uses and no record of its own, so port49 can't tell whether "+
			"it is running. Start the current port49d there. If you removed it for good, it stops counting 7 days after its last use.",
			onServer(printsafe.Line(name, 80))))
	}
	switch {
	case last == nil:
		problems = append([]string{"No port49d has reported yet. port49d's log says why."}, problems...)
	case len(running) == 0:
		what := "The last report came from %s, %s ago."
		if last.Stopped {
			what = "The last one to report, %s, stopped %s ago."
		}
		problems = append([]string{fmt.Sprintf("No port49d is reporting. "+what+" port49d's log says why.",
			printsafe.Line(last.Server, 80), span(in.Now.Sub(last.At)))}, problems...)
	}
	out.Problems = append(out.Problems, problems...)
	return running
}

// Why an old use blocks, for the line that says it.
const (
	whyNone      = iota // it does not block
	whyNoNew            // the device has used no new version from that address
	whyStillOld         // it came well after the first new use, and this port49d has seen no new one since
	whyWent             // the device went back after a new use, or changed at another port49d long before
	whyUnwritten        // the port49d may hold a later use it has not written
	whyRestarted        // the port49d restarted since, and may have lost a later use
	whyClocks           // within the clocks' difference of the first new use
	whyAddress          // from an address that this broker's inventory doesn't have for the device
)

// until is the time a use that blocks for a day stops.
func until(u store.KeyUse) string {
	return u.At.Add(unknownFor).UTC().Format("2006-01-02 15:04") + " UTC"
}

// useLine says one old use that blocks, and what ends the wait.
func useLine(in Input, d Device, u store.KeyUse, why, current int) string {
	multi := len(d.Addresses) > 1
	from, there := "", " yet"
	if multi || why == whyAddress {
		from, there = " from "+u.Addr.String(), " from that address yet"
	}
	line := fmt.Sprintf("%s used version %d%s at %s %s ago", printsafe.Line(d.Name, 80), u.Version, from,
		printsafe.Line(u.Server, 80), span(in.Now.Sub(u.At)))
	server := printsafe.Line(u.Server, 80)
	switch why {
	case whyNoNew:
		line += fmt.Sprintf(", and hasn't used version %d%s.", current, there)
		if multi {
			return line + fmt.Sprintf(" If it no longer sends from that address, take the address out of the inventory. "+
				"Otherwise give it version %d and log in to it once from that address.", current)
		}
		return line + fmt.Sprintf(" Give it version %d, then log in to it once through %s.", current, server)
	case whyStillOld:
		if multi {
			line += fmt.Sprintf(", after it first used version %d or a later one from that address.", current)
		} else {
			line += fmt.Sprintf(", after it first used version %d or a later one.", current)
		}
		return line + fmt.Sprintf(" Give it version %d for %s, then log in to it once through that server. This ends when it uses version %d there.",
			current, server, current)
	case whyWent:
		return line + fmt.Sprintf(", after it first used version %d or a later one. It counts until %s, in case another device behind the same address still has the old key.",
			current, until(u))
	case whyUnwritten:
		wait := max(time.Minute, Lag-in.Now.Sub(u.At)+time.Minute-1)
		return line + fmt.Sprintf(", and that port49d may not have written its latest use yet. Ask again in %s.", span(wait))
	case whyRestarted:
		return line + fmt.Sprintf(", and that port49d restarted since, so it may have lost a later use. It counts until %s.", until(u))
	case whyClocks:
		return line + fmt.Sprintf(", at about the time it first used version %d or a later one, which the clocks can't put in order. It counts until %s.",
			current, until(u))
	case whyAddress:
		return line + fmt.Sprintf(", and this broker's inventory doesn't have that address for it, so the inventory here may be behind. "+
			"Wait until the broker has the address, or until %s if the device no longer sends from it.", until(u))
	}
	return line
}

// waivedLine is the old use that was let go only because it is a day old.
func waivedLine(in Input, d Device, u store.KeyUse, why, current int) string {
	line := fmt.Sprintf("Check %s first: it used version %d at %s %s ago", printsafe.Line(d.Name, 80), u.Version,
		printsafe.Line(u.Server, 80), span(in.Now.Sub(u.At)))
	switch why {
	case whyWent:
		return line + fmt.Sprintf(", after it had used version %d.", current)
	case whyAddress:
		return fmt.Sprintf("Check %s first: it used version %d from %s at %s %s ago, and this broker's inventory doesn't have that address for it.",
			printsafe.Line(d.Name, 80), u.Version, u.Addr, printsafe.Line(u.Server, 80), span(in.Now.Sub(u.At)))
	}
	return line + fmt.Sprintf(", and port49 can't tell whether that was before or after it first used version %d.", current)
}

// classify says whether an old use u of a device that has used a new version
// from the same address blocks, and why. first is the device's first new use from
// that address at any port49d, firstHere and lastHere those at u's own port49d
// (zero when it has none). waived is the reason it would block but for being a
// day old, or whyNone. whyNone is the ordinary leftover from before the change (decision 83).
func classify(in Input, u store.KeyUse, first, firstHere, lastHere time.Time) (why, waived int) {
	age := in.Now.Sub(u.At)
	day := age < unknownFor
	started, known := in.started[u.Server]
	lost := known && started.After(u.At) && minTime(started, u.At.Add(Lag)).After(first.Add(-Skew))
	if lastHere.After(u.At) { // this port49d saw the new version later: one clock
		wentBack := u.At.After(firstHere)
		if wentBack || u.At.After(first.Add(Skew)) {
			switch {
			case day:
				return whyWent, whyNone
			case wentBack: // after a day only a device that went back at this port49d is named
				return whyNone, whyWent
			}
		}
		return whyNone, whyNone
	}
	near := !u.At.Before(first.Add(-Skew)) && !u.At.After(first.Add(Skew))
	switch {
	case u.At.After(first.Add(Skew)):
		return whyStillOld, whyNone
	case age < Lag:
		return whyUnwritten, whyNone
	case lost && day:
		return whyRestarted, whyNone
	case near && day:
		return whyClocks, whyNone
	case lost || near:
		return whyNone, whyClocks
	}
	return whyNone, whyNone
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// place says where one device stands, from the uses recorded under its name.
func place(in Input, k *keyInfo, d Device, uses []store.KeyUse) placed {
	p := placed{d: d, state: "not_seen"}
	var kept []store.KeyUse
	foreign := map[int]store.KeyUse{} // the newest old use from an address the inventory lacks, by version
	for _, u := range uses {
		if u.KeyRef != d.KeyRef || k.state(u.Version) == "" || u.At.After(in.Now.Add(Ahead)) || in.Now.Sub(u.At) >= KeepUses {
			continue
		}
		if !slices.Contains(d.Addresses, u.Addr) {
			if k.state(u.Version) == "old" {
				if o, ok := foreign[u.Version]; !ok || u.At.After(o.At) {
					foreign[u.Version] = u
				}
			}
			continue
		}
		if u.First.IsZero() || u.First.After(u.At) {
			u.First = u.At
		}
		kept = append(kept, u)
	}
	// What the device has used of the new versions, from each address, and at each server.
	type at struct{ addr, server string }
	firstNew := map[netip.Addr]time.Time{}
	firstAt, lastAt := map[at]time.Time{}, map[at]time.Time{}
	seenAddr := map[netip.Addr]bool{}
	var newest *store.KeyUse
	for i, u := range kept {
		seenAddr[u.Addr] = true
		if k.state(u.Version) == "old" {
			continue
		}
		if f, ok := firstNew[u.Addr]; !ok || u.First.Before(f) {
			firstNew[u.Addr] = u.First
		}
		id := at{u.Addr.String(), u.Server}
		if f, ok := firstAt[id]; !ok || u.First.Before(f) {
			firstAt[id] = u.First
		}
		if u.At.After(lastAt[id]) {
			lastAt[id] = u.At
		}
		if newest == nil || u.At.After(newest.At) {
			newest = &kept[i]
		}
	}
	waivedAt := map[int]time.Time{}
	setBlock := func(u store.KeyUse, why int) {
		if p.blocks == nil {
			p.blocks = map[int]block{}
		}
		b := block{u, useLine(in, d, u, why, k.current), why}
		// a block that means "still uses it" is shown before one that only waits; otherwise the newest
		if o, ok := p.blocks[u.Version]; !ok || (b.stillUses() && !o.stillUses()) || (b.stillUses() == o.stillUses() && u.At.After(o.use.At)) {
			p.blocks[u.Version] = b
		}
	}
	for _, u := range kept {
		if k.state(u.Version) != "old" {
			continue
		}
		f, seen := firstNew[u.Addr]
		why, waived := whyNoNew, whyNone
		if seen {
			id := at{u.Addr.String(), u.Server}
			why, waived = classify(in, u, f, firstAt[id], lastAt[id])
		}
		if waived != whyNone {
			if p.waived == nil {
				p.waived = map[int]string{}
			}
			if o, ok := waivedAt[u.Version]; !ok || u.At.After(o) {
				waivedAt[u.Version] = u.At
				p.waived[u.Version] = waivedLine(in, d, u, waived, k.current)
			}
			continue
		}
		if why != whyNone {
			setBlock(u, why)
		}
	}
	for _, u := range foreign {
		if in.Now.Sub(u.At) < unknownFor {
			setBlock(u, whyAddress)
			continue
		}
		if p.waived == nil {
			p.waived = map[int]string{}
		}
		if o, ok := waivedAt[u.Version]; !ok || u.At.After(o) {
			waivedAt[u.Version] = u.At
			p.waived[u.Version] = waivedLine(in, d, u, whyAddress, k.current)
		}
	}
	for v := range p.blocks {
		p.holds = append(p.holds, v)
	}
	slices.Sort(p.holds)
	stillUses := false
	for _, b := range p.blocks {
		stillUses = stillUses || b.stillUses()
	}
	switch {
	case len(p.holds) > 0 && (stillUses || newest == nil):
		b := p.blocks[p.holds[0]]
		for _, v := range p.holds { // the lowest version among those that still use it
			if p.blocks[v].stillUses() {
				b = p.blocks[v]
				break
			}
		}
		p.use, p.state, p.reason = &b.use, "old", b.line
	case len(p.holds) > 0: // changed and only waiting: counted under the version it uses now; the sentence names it
		p.use, p.state, p.reason = newest, k.state(newest.Version), p.blocks[p.holds[0]].line
	case newest != nil:
		p.use, p.state = newest, k.state(newest.Version)
	}
	if len(d.Addresses) > 1 && len(seenAddr) > 0 {
		for _, a := range d.Addresses {
			if !seenAddr[a] {
				p.unseen = append(p.unseen, fmt.Sprintf("port49 has never seen %s use %s.", printsafe.Line(d.Name, 80), a))
			}
		}
	}
	if p.reason == "" && len(p.waived) > 0 {
		vs := make([]int, 0, len(p.waived))
		for v := range p.waived {
			vs = append(vs, v)
		}
		slices.Sort(vs)
		p.reason = p.waived[vs[0]]
	}
	if p.reason == "" && len(p.unseen) > 0 {
		p.reason = p.unseen[0]
	}
	if d.Refused != "" {
		p.state = "refused"
		p.reason = d.Refused
	}
	return p
}

// unknownUse is an old use in the last day by a device that the inventory lacks
// under this key.
type unknownUse struct {
	use   store.KeyUse
	other string // the key the inventory has the device under, if it has it
	line  string
}

// unknownDevices is the devices that used an old version in the last day and
// that the inventory doesn't have with that key: not at all, or under another
// key. The newest use of each version, by key_ref.
func unknownDevices(in Input, keys map[string]*keyInfo, inventory map[string]string) map[string][]unknownUse {
	type id struct {
		device, keyRef string
		version        int
	}
	newest := map[id]store.KeyUse{}
	for _, u := range in.Uses {
		k := keys[u.KeyRef]
		if ref, ok := inventory[u.Device]; ok && ref == u.KeyRef {
			continue
		}
		if k == nil || k.state(u.Version) != "old" || u.At.After(in.Now.Add(Ahead)) || in.Now.Sub(u.At) >= unknownFor {
			continue
		}
		key := id{u.Device, u.KeyRef, u.Version}
		if o, ok := newest[key]; !ok || u.At.After(o.At) {
			newest[key] = u
		}
	}
	out := map[string][]unknownUse{}
	for _, u := range newest {
		x := unknownUse{use: u}
		name := printsafe.Line(u.Device, 80)
		if other, ok := inventory[u.Device]; ok {
			x.other = other
			x.line = fmt.Sprintf("%s used version %d of this key at %s %s ago, and this broker's inventory has it under the key %s. "+
				"If it was moved, wait until the broker has the change; otherwise this ends at %s, a day after that use.",
				name, u.Version, printsafe.Line(u.Server, 80), span(in.Now.Sub(u.At)), printsafe.Line(other, 80), until(u))
		} else {
			x.line = fmt.Sprintf("%s used version %d at %s %s ago, and this broker's inventory has no such device with this key. "+
				"If the device is new, wait until the broker has it. If it was set to TLS, this ends at %s, a day after that use.",
				name, u.Version, printsafe.Line(u.Server, 80), span(in.Now.Sub(u.At)), until(u))
		}
		out[u.KeyRef] = append(out[u.KeyRef], x)
	}
	for _, l := range out {
		slices.SortFunc(l, func(a, b unknownUse) int {
			return cmp.Or(cmp.Compare(a.use.Device, b.use.Device), cmp.Compare(a.use.Version, b.use.Version))
		})
	}
	return out
}

func progress(in Input, k *keyInfo, devs []placed, unknown []unknownUse, serversOK bool, running []string, out *api.KeyStatus) api.KeyProgress {
	pr := api.KeyProgress{KeyRef: k.ref, Devices: len(devs), Versions: []api.KeyVersion{}}
	shown := map[int]int{}
	last := map[int]time.Time{}
	using, waiting := map[int]int{}, map[int]int{}
	lines, checks := map[int][]string{}, map[int][]string{}
	var unseen []string
	for _, p := range devs {
		kd := api.KeyDevice{Device: p.d.Name, KeyRef: k.ref, State: p.state, Reason: p.reason}
		if p.use != nil {
			at := p.use.At
			kd.Version, kd.LastUsed, kd.Server = p.use.Version, &at, p.use.Server
		}
		switch p.state {
		case "not_seen":
			pr.NotSeen++
		case "refused":
			pr.Refused++
		default:
			shown[p.use.Version]++
			if p.use.At.After(last[p.use.Version]) {
				last[p.use.Version] = p.use.At
			}
		}
		if p.state != "refused" {
			for _, v := range p.holds {
				if p.blocks[v].stillUses() {
					using[v]++
				} else {
					waiting[v]++
				}
				lines[v] = append(lines[v], p.blocks[v].line)
			}
			for v, l := range p.waived {
				checks[v] = append(checks[v], l)
			}
			unseen = append(unseen, p.unseen...)
		}
		out.Devices = append(out.Devices, kd)
	}
	var nums []int
	for n := range k.vers {
		nums = append(nums, n)
	}
	slices.SortFunc(nums, func(a, b int) int { return cmp.Compare(b, a) })
	for _, n := range nums {
		ver := k.vers[n]
		v := api.KeyVersion{Version: n, State: k.state(n), Devices: shown[n]}
		if t, ok := last[n]; ok {
			v.LastUsed = &t
		}
		retired := ver.State == "retired" || (!ver.RetireAt.IsZero() && !in.Now.Before(ver.RetireAt))
		if !ver.RetireAt.IsZero() && !retired {
			// RetireAt is the first instant the version is refused: midnight after its last day.
			v.LastDay = ver.RetireAt.UTC().AddDate(0, 0, -1).Format("2006-01-02")
		}
		switch v.State {
		case "old":
			judge(&v, k, pr, using[n], waiting[n], lines[n], checks[n], unseen, unknown, serversOK && len(devs) > 0, running, retired, out.Problems)
		case "next":
			if v.Devices > 0 {
				v.Why = []string{fmt.Sprintf("Version %d is not current yet, and %s already %s it.", n, count(v.Devices, "device"), map[bool]string{true: "uses", false: "use"}[v.Devices == 1])}
			}
		}
		pr.Versions = append(pr.Versions, v)
	}
	return pr
}

// judge says whether an old version can go, and why not. sure is whether the
// servers and the inventory leave nothing out.
func judge(v *api.KeyVersion, k *keyInfo, pr api.KeyProgress, holders, waiting int, blockers, checks, unseen []string, unknown []unknownUse, sure bool,
	running []string, retired bool, problems []string) {
	var names, others []string
	for _, u := range unknown {
		if u.use.Version == v.Version {
			names = append(names, printsafe.Line(u.use.Device, 80))
			others = append(others, u.line)
		}
	}
	using := holders + len(names)
	slices.Sort(blockers)
	var reasons []string
	reasons = append(reasons, firstFive(blockers, "And %d more.")...)
	if pr.NotSeen > 0 && len(running) > 0 {
		reasons = append(reasons, fmt.Sprintf("port49 hasn't seen %s use any key yet. Log in to each once: `port49 keys status --devices` lists them.",
			count(pr.NotSeen, "device")))
	}
	if pr.Refused > 0 {
		reasons = append(reasons, fmt.Sprintf("port49d refuses %s, so nobody can log in there to find out. `port49 keys status --devices` says why.",
			count(pr.Refused, "device")))
	}
	reasons = append(reasons, others...)
	if pr.Devices == 0 {
		reasons = append(reasons, "No device in this broker's inventory has this key.")
	}
	sure = sure && pr.NotSeen == 0 && pr.Refused == 0
	var sentence string
	switch {
	case using > 0 || waiting > 0:
		v.Answer = "keep"
		var parts []string
		if using > 0 {
			verb := "still use it"
			if using == 1 {
				verb = "still uses it"
			}
			parts = append(parts, fmt.Sprintf("%s %s", count(using, "device"), verb))
		}
		if waiting > 0 {
			more := ""
			if using > 0 {
				more = "more "
			}
			verb := "have changed"
			if waiting == 1 {
				verb = "has changed"
			}
			parts = append(parts, fmt.Sprintf("%s %s%s and %s waiting for port49 to be sure",
				count(waiting, "device"), more, verb, map[bool]string{true: "is", false: "are"}[waiting == 1]))
		}
		sentence = fmt.Sprintf("Keep version %d: %s", v.Version, strings.Join(parts, ", and "))
		if pr.NotSeen > 0 {
			sentence += fmt.Sprintf(", and port49 hasn't seen %d other%s yet", pr.NotSeen, s(pr.NotSeen))
		}
		sentence += "."
	case !sure:
		v.Answer = "not_sure"
		sentence = fmt.Sprintf("Keep version %d for now: no device is known to use it, but port49 can't be sure.", v.Version)
	default:
		v.Answer = "can_go"
		who := onServer(running[0]) + " is reporting"
		if len(running) > 1 {
			who = fmt.Sprintf("these port49d servers are reporting: %s", joinNames(running))
		}
		sentence = fmt.Sprintf("Version %d can go: every device has used version %d (the current one) or a later one, from every address port49 has seen it use, and %s. A server that a device "+
			"has not used since the change can't be seen, so check that each device has version %d for every port49d server it knows, and at every address. "+
			"Then take version %d out of `accept` in the policy, put the policy in place, and delete its key file.",
			v.Version, k.current, who, k.current, v.Version)
		slices.Sort(checks)
		reasons = append(reasons, firstFive(checks, "And %d more.")...)
		slices.Sort(unseen)
		reasons = append(reasons, firstFive(unseen, "And %d more addresses never seen.")...)
	}
	if retired {
		sentence = fmt.Sprintf("port49d already refuses version %d.", v.Version)
		switch {
		case using+waiting > 0:
			sentence += fmt.Sprintf(" %s used it last and can't log in through port49 until %s the current key.",
				count(using+waiting, "device"), map[bool]string{true: "it has", false: "they have"}[using+waiting == 1])
		case v.Answer == "can_go":
			sentence += " No device is known to use it, so you can take it out of the policy and delete its key file."
		}
	}
	v.Why = []string{sentence}
	if v.Answer != "can_go" {
		v.Why = append(v.Why, problems...)
	}
	v.Why = append(v.Why, reasons...)
}

// firstFive is the first shownBlockers lines, then more with the number left.
func firstFive(lines []string, more string) []string {
	if len(lines) <= shownBlockers {
		return lines
	}
	return append(slices.Clone(lines[:shownBlockers]), fmt.Sprintf(more, len(lines)-shownBlockers))
}

// joinNames is a, b and c.
func joinNames(names []string) string {
	if len(names) <= 2 {
		return strings.Join(names, " and ")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// onServer is "port49d on aaa-1", or "port49d" when the server is named that.
func onServer(name string) string {
	if name == "port49d" {
		return "port49d"
	}
	return "port49d on " + name
}

func s(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func count(n int, noun string) string { return fmt.Sprintf("%d %s%s", n, noun, s(n)) }

// span is a duration in whole minutes, hours or days.
func span(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "less than a minute"
	case d < 2*time.Hour:
		return count(int(d/time.Minute), "minute")
	case d < 48*time.Hour:
		return count(int(d/time.Hour), "hour")
	}
	return count(int(d/(24*time.Hour)), "day")
}
