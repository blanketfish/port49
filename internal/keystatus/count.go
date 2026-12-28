package keystatus

import (
	"cmp"
	"fmt"
	"slices"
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
	// Lag is how long another port49d's older use may outrank a newer one: the
	// other server writes a same-version use only every RefreshEvery, and may
	// be silent for Silent before anyone knows.
	Lag = keyuse.RefreshEvery + Silent
	// KeepUses is how long a device's use is kept.
	KeepUses = 90 * 24 * time.Hour
	// KeepReporters is how long a silent port49d keeps counting.
	KeepReporters = 7 * 24 * time.Hour
	// unknownFor is how long a use by a device the inventory lacks blocks.
	unknownFor = 24 * time.Hour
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
}

type keyInfo struct {
	ref     string
	current int
	vers    map[int]Version
}

// state is a version's role: current, next (not yet current) or old.
func (k *keyInfo) state(n int) string {
	if _, ok := k.vers[n]; !ok {
		return ""
	}
	switch {
	case n == k.current:
		return "current"
	case n > k.current:
		return "next"
	}
	return "old"
}

// placed is where one device stands.
type placed struct {
	d      Device
	state  string // current, next, old, not_seen, refused
	use    *store.KeyUse
	holds  []int // the old versions it may still use
	reason string
}

// Count works out how far each shared key's rotation is. It is pure. A device
// needs positive proof to count as moved on: a missing record is "not seen",
// never "done".
func Count(in Input) api.KeyStatus {
	out := api.KeyStatus{
		At: in.Now, Keys: []api.KeyProgress{}, Devices: []api.KeyDevice{}, Servers: []api.KeyServer{},
		Problems: []string{}, TLSDevices: in.TLS, OneRegion: in.OneRegion, InMemory: in.InMemory,
	}
	reporting := servers(&in, &out)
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
	inventory := map[string]bool{}
	for _, d := range in.Devices {
		inventory[d.Name] = true
		addKey(d.KeyRef)
	}

	perKey := map[string][]placed{}
	for _, d := range in.Devices {
		perKey[d.KeyRef] = append(perKey[d.KeyRef], place(in, keys[d.KeyRef], d, byDevice[d.Name]))
	}
	unknown := unknownDevices(in, keys, inventory)

	slices.Sort(refs)
	for _, ref := range refs {
		ki := keys[ref]
		out.Keys = append(out.Keys, progress(in, ki, perKey[ref], unknown[ref], ok, reporting, &out))
	}
	for _, list := range unknown {
		for _, u := range list {
			at := u.At
			out.Devices = append(out.Devices, api.KeyDevice{Device: u.Device, KeyRef: u.KeyRef, Version: u.Version,
				State: "not_in_inventory", LastUsed: &at, Server: u.Server})
		}
	}
	slices.SortFunc(out.Devices, func(a, b api.KeyDevice) int {
		return cmp.Or(cmp.Compare(a.Device, b.Device), cmp.Compare(a.KeyRef, b.KeyRef))
	})
	return out
}

// servers fills out.Servers and the problems that are about them, and says
// how many port49d servers report.
func servers(in *Input, out *api.KeyStatus) int {
	rs := slices.Clone(in.Reporters)
	slices.SortFunc(rs, func(a, b store.KeyReporter) int { return cmp.Compare(a.Server, b.Server) })
	var problems []string
	var last *store.KeyReporter
	reporting := 0
	for i, r := range rs {
		age := in.Now.Sub(r.At)
		if age > KeepReporters {
			continue
		}
		if last == nil || r.At.After(last.At) {
			last = &rs[i]
		}
		s := api.KeyServer{Name: r.Server, Started: r.Started, LastReport: r.At}
		name := printsafe.Line(r.Server, 80)
		switch {
		case r.At.After(in.Now.Add(Ahead)):
			s.State = "clock_ahead"
			problems = append(problems, fmt.Sprintf("port49d on %s has a clock that is %s ahead. Set it right.", name, span(-age)))
		case age > Silent:
			s.State = "silent"
			problems = append(problems, fmt.Sprintf("port49d on %s last reported %s ago. Start it, or check that it reaches etcd. "+
				"If you removed it for good, it stops counting 7 days after that report.", name, span(age)))
		default:
			s.State = "reporting"
			reporting++
		}
		out.Servers = append(out.Servers, s)
	}
	switch {
	case last == nil:
		problems = append([]string{"No port49d has reported yet. port49d's log says why."}, problems...)
	case reporting == 0:
		problems = append([]string{fmt.Sprintf("No port49d is reporting. The last report came from %s, %s ago. port49d's log says why.",
			printsafe.Line(last.Server, 80), span(in.Now.Sub(last.At)))}, problems...)
	}
	out.Problems = append(out.Problems, problems...)
	return reporting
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
		kept = append(kept, u)
	}
	if len(kept) > 0 {
		// The newest use gives the version; at the same time the old version wins.
		newest := kept[0]
		for _, u := range kept[1:] {
			switch {
			case u.At.After(newest.At):
				newest = u
			case u.At.Equal(newest.At) && k.state(u.Version) == "old" &&
				(k.state(newest.Version) != "old" || u.Version < newest.Version):
				newest = u
			}
		}
		shown := newest
		holds := map[int]bool{}
		if k.state(newest.Version) == "old" {
			holds[newest.Version] = true
		}
		// Another port49d may hold a later use that it hasn't written yet.
		for _, r := range kept {
			if r.Version == newest.Version || k.state(r.Version) != "old" || in.Now.Sub(r.At) >= Lag {
				continue
			}
			later := false
			for _, o := range kept {
				if o.Server == r.Server && o.At.After(r.At) {
					later = true
				}
			}
			if !later {
				holds[r.Version] = true
			}
		}
		for v := range holds {
			p.holds = append(p.holds, v)
		}
		slices.Sort(p.holds)
		if len(p.holds) > 0 {
			for _, r := range kept {
				if r.Version == p.holds[0] && (shown.Version != p.holds[0] || r.At.After(shown.At)) {
					shown = r
				}
			}
		}
		p.use = &shown
		p.state = k.state(shown.Version)
	}
	if d.Refused != "" {
		p.state = "refused"
		p.reason = d.Refused
	}
	return p
}

// unknownDevices is the devices that used an old version in the last day and
// that the inventory doesn't have, newest use of each, by key_ref.
func unknownDevices(in Input, keys map[string]*keyInfo, inventory map[string]bool) map[string][]store.KeyUse {
	newest := map[[2]string]store.KeyUse{}
	for _, u := range in.Uses {
		k := keys[u.KeyRef]
		if inventory[u.Device] || k == nil || k.state(u.Version) != "old" ||
			u.At.After(in.Now.Add(Ahead)) || in.Now.Sub(u.At) >= unknownFor {
			continue
		}
		id := [2]string{u.Device, u.KeyRef}
		if o, ok := newest[id]; !ok || u.At.After(o.At) {
			newest[id] = u
		}
	}
	out := map[string][]store.KeyUse{}
	for _, u := range newest {
		out[u.KeyRef] = append(out[u.KeyRef], u)
	}
	for _, l := range out {
		slices.SortFunc(l, func(a, b store.KeyUse) int { return cmp.Compare(a.Device, b.Device) })
	}
	return out
}

func progress(in Input, k *keyInfo, devs []placed, unknown []store.KeyUse, serversOK bool, reporting int, out *api.KeyStatus) api.KeyProgress {
	pr := api.KeyProgress{KeyRef: k.ref, Devices: len(devs), Versions: []api.KeyVersion{}}
	shown := map[int]int{}
	last := map[int]time.Time{}
	holders := map[int]int{}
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
			for _, v := range p.holds {
				holders[v]++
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
		if !ver.RetireAt.IsZero() {
			// RetireAt is the first instant the version is refused: midnight after its last day.
			v.LastDay = ver.RetireAt.UTC().AddDate(0, 0, -1).Format("2006-01-02")
		}
		if v.State == "old" {
			retired := ver.State == "retired" || (!ver.RetireAt.IsZero() && !in.Now.Before(ver.RetireAt))
			judge(&v, k, pr, holders[n], unknown, serversOK, reporting, retired, out.Problems)
		}
		pr.Versions = append(pr.Versions, v)
	}
	return pr
}

// judge says whether an old version can go, and why not.
func judge(v *api.KeyVersion, k *keyInfo, pr api.KeyProgress, holders int, unknown []store.KeyUse, serversOK bool,
	reporting int, retired bool, problems []string) {
	var names []string
	for _, u := range unknown {
		if u.Version == v.Version {
			names = append(names, printsafe.Line(u.Device, 80))
		}
	}
	using := holders + len(names)
	var reasons []string
	if pr.NotSeen > 0 {
		reasons = append(reasons, fmt.Sprintf("port49 hasn't seen %s use any key yet. Log in to each once: `port49 keys status --devices` lists them.",
			count(pr.NotSeen, "device")))
	}
	if pr.Refused > 0 {
		reasons = append(reasons, fmt.Sprintf("port49d refuses %s, so nobody can log in there to find out. `port49 keys status --devices` says why.",
			count(pr.Refused, "device")))
	}
	for _, n := range names {
		reasons = append(reasons, fmt.Sprintf("%s used version %d in the last day and isn't in this broker's inventory. "+
			"If the device is new, wait until the broker has it.", n, v.Version))
	}
	sure := serversOK && pr.NotSeen == 0 && pr.Refused == 0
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
		if reporting == 1 {
			sentence = fmt.Sprintf("Version %d can go: every device has used version %d since, and port49d is reporting.", v.Version, k.current)
		} else {
			sentence = fmt.Sprintf("Version %d can go: every device has used version %d since, and all %d port49d servers are reporting.",
				v.Version, k.current, reporting)
		}
	}
	if retired {
		sentence = fmt.Sprintf("port49d already refuses version %d.", v.Version)
		if using > 0 {
			sentence += fmt.Sprintf(" %s used it last and can't log in through port49 until %s the current key.",
				count(using, "device"), map[bool]string{true: "it has", false: "they have"}[using == 1])
		}
	}
	v.Why = append([]string{sentence}, reasons...)
	if v.Answer != "can_go" {
		v.Why = append(v.Why, problems...)
	}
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
