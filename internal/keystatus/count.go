package keystatus

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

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
	// an entry is written again every RefreshEvery, and the port49d may be
	// silent for Silent before anyone knows.
	Lag = keyuse.RefreshEvery + Silent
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
}

// block is the old use that blocks a version for a device.
type block struct {
	use  store.KeyUse
	line string // the sentence that says it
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
			problems = append(problems, fmt.Sprintf("port49d on %s has a clock that is %s ahead. Set it right.", name, span(-age)))
		case r.Stopped:
			s.State = "stopped"
		case age > Silent:
			s.State = "silent"
			problems = append(problems, fmt.Sprintf("port49d on %s last reported %s ago. Start it, or check that it reaches etcd. "+
				"If you removed it for good, it stops counting 7 days after that report.", name, span(age)))
		default:
			s.State = "reporting"
			running = append(running, name)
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
		problems = append(problems, fmt.Sprintf("port49d on %s has stored uses and no record of its own, so port49 can't tell whether "+
			"it is running. Start the current port49d there. If you removed it for good, it stops counting 7 days after its last use.",
			printsafe.Line(name, 80)))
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
	whyNoNew     = iota // the device has used no newer version from that address
	whyAfter            // it came after the device's first use of a newer one
	whyUnwritten        // the port49d may hold a later use it has not written
	whyRestarted        // the port49d restarted since, and may have lost a later use
	whyClocks           // within the clocks' difference of the first newer use
)

// useLine says one old use that blocks.
func useLine(in Input, d Device, u store.KeyUse, why, current int) string {
	from, tail := "", " yet."
	multi := len(d.Addresses) > 1
	if multi {
		from, tail = " from "+u.Addr.String(), " from that address yet."
	}
	line := fmt.Sprintf("%s used version %d%s at %s %s ago", printsafe.Line(d.Name, 80), u.Version, from,
		printsafe.Line(u.Server, 80), span(in.Now.Sub(u.At)))
	switch why {
	case whyAfter:
		if multi {
			return line + fmt.Sprintf(", after it first used version %d or a later one from that address.", current)
		}
		return line + fmt.Sprintf(", after it first used version %d or a later one.", current)
	case whyUnwritten:
		return line + ", and that port49d may not have written its latest use yet."
	case whyRestarted:
		return line + ", and that port49d restarted since, so it may have lost a later use."
	case whyClocks:
		return line + fmt.Sprintf(", at about the time it first used version %d or a later one, which the clocks can't put in order.", current)
	}
	return line + fmt.Sprintf(", and hasn't used version %d", current) + tail
}

// blockLine is the line for an old use u of a device that has used a newer
// version from the same address: first is its first such use at any port49d,
// firstHere and lastHere those at u's own port49d (zero when it has none). It is
// "" when u is the ordinary leftover from before the change (decision 83).
func blockLine(in Input, d Device, current int, u store.KeyUse, first, firstHere, lastHere time.Time) string {
	age := in.Now.Sub(u.At)
	started, known := in.started[u.Server]
	lost := known && started.After(u.At) && minTime(started, u.At.Add(Lag)).After(first.Add(-Skew)) && age < unknownFor
	if lastHere.After(u.At) { // this port49d saw the newer version later: one clock
		if (u.At.After(firstHere) || u.At.After(first.Add(Skew))) && age < unknownFor {
			return useLine(in, d, u, whyAfter, current)
		}
		return ""
	}
	switch {
	case u.At.After(first.Add(Skew)):
		return useLine(in, d, u, whyAfter, current)
	case age < Lag:
		return useLine(in, d, u, whyUnwritten, current)
	case lost:
		return useLine(in, d, u, whyRestarted, current)
	case !u.At.Before(first.Add(-Skew)) && !u.At.After(first.Add(Skew)) && age < unknownFor:
		return useLine(in, d, u, whyClocks, current)
	}
	return ""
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
	for _, u := range uses {
		if u.KeyRef != d.KeyRef || k.state(u.Version) == "" || !slices.Contains(d.Addresses, u.Addr) ||
			u.At.After(in.Now.Add(Ahead)) || in.Now.Sub(u.At) >= KeepUses {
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
	var newest *store.KeyUse
	for i, u := range kept {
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
	for _, u := range kept {
		if k.state(u.Version) != "old" {
			continue
		}
		f, seen := firstNew[u.Addr]
		var line string
		if !seen {
			line = useLine(in, d, u, whyNoNew, k.current)
		} else {
			line = blockLine(in, d, k.current, u, f, firstAt[at{u.Addr.String(), u.Server}], lastAt[at{u.Addr.String(), u.Server}])
		}
		if line == "" {
			continue // the ordinary leftover from before the change
		}
		if p.blocks == nil {
			p.blocks = map[int]block{}
		}
		if o, ok := p.blocks[u.Version]; !ok || u.At.After(o.use.At) {
			p.blocks[u.Version] = block{u, line}
		}
	}
	for v := range p.blocks {
		p.holds = append(p.holds, v)
	}
	slices.Sort(p.holds)
	switch {
	case len(p.holds) > 0:
		b := p.blocks[p.holds[0]]
		p.use, p.state, p.reason = &b.use, "old", b.line
	case newest != nil:
		p.use, p.state = newest, k.state(newest.Version)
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
			x.line = fmt.Sprintf("%s used version %d of this key in the last day, and this broker's inventory has it under the key %s. "+
				"If it was moved, wait until the broker has the change.", name, u.Version, printsafe.Line(other, 80))
		} else {
			x.line = fmt.Sprintf("%s used version %d in the last day, and this broker's inventory has no such device with this key. "+
				"If the device is new, or was just set to TLS, wait until the broker has it.", name, u.Version)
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
	holders := map[int]int{}
	lines := map[int][]string{}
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
				holders[v]++
				lines[v] = append(lines[v], p.blocks[v].line)
			}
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
			judge(&v, k, pr, holders[n], lines[n], unknown, serversOK && len(devs) > 0, running, retired, out.Problems)
		case "next":
			if v.Devices > 0 {
				v.Why = []string{fmt.Sprintf("Version %d is not current yet, and %s already use it.", n, count(v.Devices, "device"))}
			}
		}
		pr.Versions = append(pr.Versions, v)
	}
	return pr
}

// judge says whether an old version can go, and why not. sure is whether the
// servers and the inventory leave nothing out.
func judge(v *api.KeyVersion, k *keyInfo, pr api.KeyProgress, holders int, blockers []string, unknown []unknownUse, sure bool,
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
	for i, l := range blockers {
		if i == shownBlockers {
			reasons = append(reasons, fmt.Sprintf("And %d more.", len(blockers)-shownBlockers))
			break
		}
		reasons = append(reasons, l)
	}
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
	case using > 0:
		v.Answer = "keep"
		sentence = fmt.Sprintf("Keep version %d: %s", v.Version, count(using, "device"))
		if using == 1 {
			sentence += " still uses it"
		} else {
			sentence += " still use it"
		}
		if pr.NotSeen > 0 {
			sentence += fmt.Sprintf(", and port49 hasn't seen %d other%s yet", pr.NotSeen, s(pr.NotSeen))
		}
		sentence += "."
	case !sure:
		v.Answer = "not_sure"
		sentence = fmt.Sprintf("Keep version %d for now: no device is known to use it, but port49 can't be sure.", v.Version)
	default:
		v.Answer = "can_go"
		who := fmt.Sprintf("port49d on %s is reporting", running[0])
		if len(running) > 1 {
			who = fmt.Sprintf("these port49d servers are reporting: %s", joinNames(running))
		}
		sentence = fmt.Sprintf("Version %d can go: every device has used version %d (the current one) or a later one, and %s. A server that a device "+
			"has not used since the change can't be seen, so check that each device has version %d for every port49d server it knows. "+
			"Then take version %d out of `accept` in the policy, put the policy in place, and delete its key file.",
			v.Version, k.current, who, k.current, v.Version)
	}
	if retired {
		sentence = fmt.Sprintf("port49d already refuses version %d.", v.Version)
		switch {
		case using > 0:
			sentence += fmt.Sprintf(" %s used it last and can't log in through port49 until %s the current key.",
				count(using, "device"), map[bool]string{true: "it has", false: "they have"}[using == 1])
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

// joinNames is a, b and c.
func joinNames(names []string) string {
	if len(names) <= 2 {
		return strings.Join(names, " and ")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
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
