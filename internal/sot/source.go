package sot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/blanketfish/port49/internal/admission"
)

// Config is one netbox or nautobot source as port49-inventory.yaml gives it;
// internal/inventory's Load checks every field before New sees it.
type Config struct {
	Name, Product string
	// URL is https, with a named CAFile (decision 31).
	URL, CAFile string
	Token       Secret
	// Profile, set, is taken in place of the detected one.
	Profile string
	// API is "auto" (GraphQL, REST on a 404), "graphql" or "rest".
	API      string
	PageSize int
	Mapping  Mapping
	// VirtualMachines, set, reads the source's virtual machines too, with this filter in place of Mapping's.
	VirtualMachines *Filter
	// TagIsDefault and VMTagIsDefault are whether the tags of Mapping's filter, and of VirtualMachines', are the default
	// the config left them to rather than a list it wrote, which changes what a missing tag says.
	TagIsDefault, VMTagIsDefault bool
	// Log is where the source says what it found, once each: its release
	// and profile, a rebuilt next, a fact it could not read.
	Log io.Writer
}

// maxNotes bounds the notes a source remembers as said, its own and its
// devices' each: past it, a note is not said again, and memory stays bounded
// whatever a source sends.
const maxNotes = 256

// Source is one NetBox or Nautobot source: an inventory.Source.
type Source struct {
	cfg Config
	c   *client

	mu         sync.Mutex
	noTagged   string          // sayNoTaggedDevices
	said       map[string]bool // the source's own notes said
	saidDevice map[string]bool // notes of single devices said
	shown      string          // the release, profile and API last said
	// last is the names of the devices the last successful read kept, nil
	// before one: what a read that lacks one of them must confirm is gone.
	last map[string]bool
	// onTLS is the devices the last bundle published holds on TLS, set whole
	// (WasOnTLS) and never written to.
	onTLS map[string]bool
	// published is the devices the last bundle published holds from this source, by name (LastPublished), and stuckOn
	// the device a check last found a hidden field on.
	published map[string]admission.Device
	stuckOn   *stuck
	fleet     *fleet // PublishedAnywhere
	// without is the devices last said to have no location of a type, by attribute (sayWithout).
	without map[string]string
	// hadInterfaces is whether a read gave a kept device an interface address.
	hadInterfaces bool
	// machines reads the virtual machines, nil when nobody asked for them: the same source with their filter, and with
	// what it has said and found kept apart.
	machines *Source
}

// New is the source cfg describes. It reads the CA file once, so a missing
// one is said at start.
func New(cfg Config) (*Source, error) {
	c, err := newClient(cfg.URL, cfg.CAFile, cfg.Token, cfg.Product)
	if err != nil {
		return nil, fmt.Errorf("source %s: %w", cfg.Name, err)
	}
	s := &Source{cfg: cfg, c: c, said: map[string]bool{}, saidDevice: map[string]bool{}}
	if cfg.VirtualMachines != nil {
		only := cfg
		only.Mapping.Filter, only.VirtualMachines = *cfg.VirtualMachines, nil
		s.machines = &Source{cfg: only, c: c, said: map[string]bool{}, saidDevice: map[string]bool{}}
	}
	return s, nil
}

func (s *Source) Name() string { return s.cfg.Name }

// Copy is a source that reads the same and knows what s knows, and whose reads leave nothing in s: for a dry run. It says
// what it says to log. A new Source would not do: what a read takes for hidden depends on the reads before it.
func (s *Source) Copy(log io.Writer) *Source {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := &Source{cfg: s.cfg, c: s.c, said: maps.Clone(s.said), saidDevice: maps.Clone(s.saidDevice), shown: s.shown,
		noTagged: s.noTagged, last: maps.Clone(s.last), onTLS: maps.Clone(s.onTLS), published: maps.Clone(s.published), without: maps.Clone(s.without),
		hadInterfaces: s.hadInterfaces, fleet: s.fleet}
	out.cfg.Log = log
	if s.stuckOn != nil {
		at := *s.stuckOn
		out.stuckOn = &at
	}
	if s.machines != nil {
		out.machines = s.machines.Copy(log)
	}
	return out
}

// AddressWanted is the address this source's devices need.
func (s *Source) AddressWanted() string { return s.cfg.Mapping.Addresses.Wanted() }

// Wanted is the address a device needs for a to find one.
func (a Addresses) Wanted() string {
	onInterface := "an IP address on an interface in addresses.interfaces"
	if a.AllInterfaces {
		onInterface = "an IP address on an interface"
	}
	switch {
	case a.Primary && len(a.Interfaces) == 0 && !a.AllInterfaces:
		return "a primary IP"
	case a.Primary:
		return "a primary IP or " + onInterface
	}
	return onInterface
}

// listing is one read of the source: the devices kept, and each list read.
type listing struct {
	inv   admission.Inventory
	parts []part
	// fail is the error for the devices left out of each list for a hidden field, if they may not be.
	fail []func() error
}

// maxConfirm is the most absent names a read confirms one by one. Past it,
// the list is read once more instead, and taken only if both reads list the
// same names: one more list read, whatever the size of the removal, where a
// request a name would outlast sync_timeout on a large one (plan 6c Task 8
// review I1).
const maxConfirm = 256

// Fetch reads every device: the release from /api/status/ and its profile,
// the list over GraphQL — checked against REST's count — or over REST, and
// each device through the mapping. A device the last read kept and this one
// lacks is confirmed gone before it counts as removed (removal
// confirmation): offset paging skips a live device at a page boundary when a
// rename moves one from before the boundary to after it, or a delete before
// it meets an insert after it, and every count still holds. Up to
// maxConfirm such devices are each asked for by name; one still there and
// in scope reads the list once more, and a second such read fails the
// sync. Past maxConfirm, a second whole read must list the same names, as
// the policy watcher's two reads must agree (spec §5, "Policy reload"); a
// skip is a race at a boundary, which a second read does not repeat unless
// the edits still run. Either way a shifting list fails the sync and never
// reads as a removal. Every request is under ctx, which the syncer bounds by
// sync_timeout. Nothing it reads can assign a key.
func (s *Source) Fetch(ctx context.Context) (admission.Inventory, error) {
	inv, err := s.fetch(ctx)
	if err == nil {
		s.sayNoTaggedDevices(len(inv.Devices) == 0)
	}
	return inv, err
}

// sayNoTaggedDevices holds, for a source that reads by the default tag and kept no device, the plain words that say why and what to
// do, and says them to the log once. The read itself is an ordinary answer, as it is for the same tag written out: the other sources
// go on, and the limits on removals protect a running list.
func (s *Source) sayNoTaggedDevices(empty bool) {
	text := ""
	if empty && s.cfg.TagIsDefault && len(s.cfg.Mapping.Filter.Tags) > 0 {
		f := s.cfg.Mapping.Filter
		need := "a device needs the tag " + strconv.Quote(f.Tags[0]) + " (the default for filter.tags)"
		if len(f.Status) > 0 {
			need += ", the status " + strings.Join(f.Status, " or ")
		}
		if f.HasPrimaryIP {
			need += " and a primary IP"
		}
		text = fmt.Sprintf("read no device: %s. That is normal until the first device has the tag: make it in %s and put it on the "+
			"devices port49 should know, or set filter.tags in port49-inventory.yaml (filter.tags: [] reads every device with a status that "+
			"is kept)", need, productName(s.cfg.Product))
	}
	s.mu.Lock()
	s.noTagged = ""
	if text != "" {
		s.noTagged = "source " + s.cfg.Name + " " + text
	}
	s.mu.Unlock()
	if text != "" {
		s.note(text)
	}
}

// NoTaggedDevices is the line sayNoTaggedDevices holds from the last read, or "" when that read kept a device, or the source
// reads by a tag the config wrote. A dry run and the syncer's own refusal of an empty list say it.
func (s *Source) NoTaggedDevices() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.noTagged
}

func (s *Source) fetch(ctx context.Context) (admission.Inventory, error) {
	s.mu.Lock()
	last := s.last
	s.mu.Unlock()
	for try := 0; ; try++ {
		l, err := s.read(ctx)
		if err != nil {
			return admission.Inventory{}, err
		}
		absent := absentFrom(last, l)
		if len(absent) > maxConfirm {
			again, err := s.read(ctx)
			if err != nil {
				return admission.Inventory{}, err
			}
			if !slices.EqualFunc(l.parts, again.parts, func(a, b part) bool { return maps.Equal(a.names, b.names) }) {
				return admission.Inventory{}, fmt.Errorf("%d devices the last sync read are gone, and the list "+
					"changed between two reads; the next sync reads it again", len(absent))
			}
			return s.accept(again), nil
		}
		skipped, err := s.skipped(ctx, l, absent)
		if err != nil {
			return admission.Inventory{}, err
		}
		if !skipped {
			return s.accept(l), nil
		}
		if try == 1 {
			return admission.Inventory{}, errors.New("two reads running lacked a device the last sync read that " +
				"is still there and in scope when asked for by name: the list shifted during the read (a rename, " +
				"or a delete and an insert, across a page boundary); the next sync reads it again")
		}
	}
}

// ConfirmAgainst sets the names the next read confirms a removal against:
// the syncer gives the names the bundle in force holds for this source, so a
// read it refused is no baseline, and a restart confirms against the bundle
// it restored rather than nothing (plan 6c final review M2). Without it, the
// last read this source kept is the baseline.
func (s *Source) ConfirmAgainst(names []string) {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	s.mu.Lock()
	s.last = set
	s.mu.Unlock()
}

// WasOnTLS gives the source the names of the devices the last bundle
// published holds on TLS, whichever source they came from (spec §10, "A synced
// device's transport"). The syncer gives them before each Fetch.
func (s *Source) WasOnTLS(names map[string]bool) {
	if s.machines != nil {
		s.machines.WasOnTLS(names)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onTLS = maps.Clone(names)
}

// accept remembers the names l kept, for the next read to confirm against,
// and is l's devices.
func (s *Source) accept(l listing) admission.Inventory {
	kept := make(map[string]bool, len(l.inv.Devices))
	for _, d := range l.inv.Devices {
		if d.Name != "" {
			kept[d.Name] = true
		}
	}
	s.mu.Lock()
	s.last = kept
	s.mu.Unlock()
	return l.inv
}

// absentFrom is the names in last that l may lack, sorted.
func absentFrom(last map[string]bool, l listing) []string {
	kept := make(map[string]bool, len(l.inv.Devices))
	for _, d := range l.inv.Devices {
		kept[d.Name] = true
	}
	var out []string
	for _, name := range sortedKeys(last) {
		if l.lacks(name, kept) {
			out = append(out, name)
		}
	}
	return out
}

// skipped is whether some device in absent is still there by name and kept
// by the filter: a device the read skipped, not one removed. It asks for
// each over REST's ?name= (L30: count 1 on every release), at most
// maxConfirm, and stops at the first still there. One maxFetch budget bounds
// the bytes the pass transfers; each answer is dropped once read, so it is
// not memory held.
func (s *Source) skipped(ctx context.Context, l listing, absent []string) (bool, error) {
	b := newBudget()
	for _, name := range absent {
		for _, in := range l.parts {
			if in.names[name] {
				continue
			}
			devs, err := s.c.restNamed(ctx, in.p, name, b)
			if err != nil {
				return false, err
			}
			for _, raw := range devs {
				if _, keep, _ := in.src.cfg.Mapping.device(in.p, "rest", raw); keep {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// read is one whole read: the release, the profile, the list and the map.
func (s *Source) read(ctx context.Context) (listing, error) {
	var status map[string]any
	if err := s.c.getJSON(ctx, s.c.at("/api/status/", nil), &status); err != nil {
		return listing{}, err
	}
	v, err := versionOf(status, s.cfg.Product)
	if err != nil {
		return listing{}, err
	}
	p, measured, err := Detect(v, s.cfg.Profile)
	if err != nil {
		return listing{}, err
	}
	if n := detectNote(v, p, measured, s.cfg.Profile); n != "" {
		s.note(n)
	}
	api := s.cfg.API
	if api == "" || api == "auto" {
		api = "graphql"
	}
	if err := s.check(p, api); err != nil {
		return listing{}, err
	}
	l, err := s.readList(ctx, p, api)
	if errors.Is(err, errNoGraphQL) && (s.cfg.API == "" || s.cfg.API == "auto") {
		if cerr := s.check(p, "rest"); cerr != nil {
			return listing{}, fmt.Errorf("GraphQL answered HTTP 404, and %w", cerr)
		}
		s.note("GraphQL answered HTTP 404, so the devices are read over REST; set api: rest to say so, or turn " +
			"GraphQL on")
		api = "rest"
		l, err = s.readList(ctx, p, api)
	}
	if err == nil && s.machines != nil {
		l, err = s.readMachines(ctx, p, api, l)
	}
	if err == nil {
		err = l.judgeWithheld()
	}
	if err != nil {
		return listing{}, err
	}
	s.show(v, p, api)
	return l, nil
}

// check is whether p gives over api what the mapping reads, of devices and of the virtual machines if they are read.
func (s *Source) check(p Profile, api string) error {
	if err := s.cfg.Mapping.check(p, api); err != nil || s.machines == nil {
		return err
	}
	return s.machines.cfg.Mapping.check(p.virtualMachines(), api)
}

// readList is one list of the source, p's, read over api and through the map.
func (s *Source) readList(ctx context.Context, p Profile, api string) (listing, error) {
	var raws []map[string]any
	var out *withheld
	var err error
	if api == "graphql" {
		raws, out, err = s.seen(ctx, p)
	} else {
		var rebuilt bool
		raws, rebuilt, err = s.c.restDevices(ctx, p, s.cfg.PageSize)
		if rebuilt {
			s.note("a page's next names another scheme, host or port than url; it is rebuilt on url, and the token " +
				"is sent nowhere else: check the proxy's Host and X-Forwarded-Proto headers")
		}
		if err == nil {
			out, err = s.hiddenAtDepth(p, raws)
		}
	}
	if err != nil {
		return listing{}, err
	}
	names := make(map[string]bool, len(raws))
	l := listing{parts: []part{{s, p, names}}}
	m := s.cfg.Mapping
	if out == nil {
		out = newWithheld()
	}
	in := slices.DeleteFunc(slices.Clone(raws), func(raw map[string]any) bool {
		id := keyOf(raw, "id")
		return len(out.hidden[id])+len(out.unchecked[id]) > 0
	})
	if m.placed, err = s.places(ctx, p, api, in); err != nil {
		return listing{}, err
	}
	regions, err := s.regions(ctx, p, api, in)
	if err != nil {
		return listing{}, err
	}
	if len(regions) > 0 {
		if m.places == nil {
			m.places = map[string]map[string]string{}
		}
		maps.Copy(m.places, regions)
	}
	s.sayUnknownFields(p, api, in)
	s.mu.Lock()
	m.onTLS = s.onTLS
	s.mu.Unlock()
	if len(out.hidden) > 0 {
		l.fail = append(l.fail, out.fail)
	}
	filled := m.TransportField == ""
	for _, raw := range raws {
		if n, _ := raw["name"].(string); n != "" {
			names[n] = true
		}
		d, keep, notes := m.device(p, api, raw)
		if w, ok := out.of(p, raw, d); ok && keep {
			l.inv.Withheld = append(l.inv.Withheld, w)
			continue
		}
		for _, n := range notes {
			s.deviceNote(n)
		}
		if keep {
			l.inv.Devices = append(l.inv.Devices, d)
			filled = filled || !blank(m.transportValue(p, api, raw))
		}
	}
	if !filled && len(l.inv.Devices) > 0 {
		who := "Every " + p.kind().one
		if m.defaultTransport() == admission.TransportTCP {
			who = "A " + p.kind().one + " that wasn't on TLS"
		}
		s.note(fmt.Sprintf("no %s has a value in %s. %s gets the source's transport, %s. If you filled it in, check "+
			"the field's key", p.kind().one, m.TransportField, who, m.defaultTransport()))
	}
	// Pre-flight M14: a default path many installations leave empty
	// (Nautobot's platform.network_driver) leaves every device out, one line
	// each; say once where to look.
	devs := l.inv.Devices
	if noPlatform := len(devs) - withPlatform(devs); len(devs) > 0 && noPlatform*2 > len(devs) {
		s.note(fmt.Sprintf("%d of %d %s give no %s, so they have no platform and are left out: map "+
			"platform to another path (map: {platform: ...}, e.g. platform.name or platform.slug)", noPlatform,
			len(devs), p.kind().many, s.cfg.Mapping.mapOf(p)["platform"]))
	}
	return l, nil
}

// detectNote is what the source says of the profile it reads v with, or "":
// a release no lab run measured, read by detection or by override. A measured
// release read by override is not said to be unmeasured.
func detectNote(v Version, p Profile, measured bool, override string) string {
	if measured {
		return ""
	}
	release := productName(v.Product) + " " + v.Text
	if override == "" {
		return fmt.Sprintf("%s is not a release a lab run measured (%s); it is read with profile %s, and a field "+
			"it does not give fails the sync", release, measuredList(v.Product), p.Name)
	}
	return fmt.Sprintf("%s is not a release a lab run measured (%s); it is read as profile %s by override, "+
		"and a field it does not give fails the sync", release, measuredList(v.Product), p.Name)
}

func withPlatform(devs []admission.Device) int {
	n := 0
	for _, d := range devs {
		if d.Platform != "" {
			n++
		}
	}
	return n
}

// graphql is the GraphQL list, taken only when its length equals REST's
// count read before it and after it (pre-flight I1, amending decision 31's
// "either"): a server cap, or a page boundary lost to a concurrent delete —
// which shortens the list and the after count alike — would otherwise drop
// a live device. The next sync, or the debouncer's one more, reads it again.
func (s *Source) graphql(ctx context.Context, p Profile, sel selection) ([]map[string]any, error) {
	before, err := s.c.restCount(ctx, p)
	if err != nil {
		return nil, err
	}
	devs, err := s.c.graphqlDevices(ctx, p, sel, s.cfg.PageSize)
	if err != nil {
		return nil, err
	}
	after, err := s.c.restCount(ctx, p)
	if err != nil {
		return nil, err
	}
	if n := len(devs); n != before || before != after {
		return nil, fmt.Errorf("GraphQL gave %d %s and REST counts %d before and %d after: a page was lost, "+
			"a server capped the list, or the list changed during the sync; the next sync reads it again", n,
			p.kind().many, before, after)
	}
	return devs, nil
}

// show says the release, the profile and the API read, when they change.
func (s *Source) show(v Version, p Profile, api string) {
	named := ""
	if s.cfg.Profile != "" {
		named = " (named)"
	}
	over := map[string]string{"graphql": "GraphQL", "rest": "REST"}[api]
	line := fmt.Sprintf("%s %s, profile %s%s, over %s", productName(v.Product), v.Text, p.Name, named, over)
	s.mu.Lock()
	defer s.mu.Unlock()
	if line != s.shown {
		s.shown = line
		fmt.Fprintf(s.cfg.Log, "port49-inventory: source %s: %s\n", s.cfg.Name, line)
	}
}

// note says text, a fact of the source itself, once.
func (s *Source) note(text string) { s.noteAs(text, text) }

// noteAs says text once for key, whatever else text holds then.
func (s *Source) noteAs(key, text string) { s.sayOnce(s.said, key, text) }

// deviceNote says text, a fact of one device, once. Device notes are bounded
// apart from the source's, so a fleet of them cannot use up the bound and
// silence a rebuilt next or a fallback (plan 6c final review M3).
func (s *Source) deviceNote(text string) { s.sayOnce(s.saidDevice, text, text) }

// forget lets a note said for key be said again.
func (s *Source) forget(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.said, key)
}

// sayOnce says text unless said holds key or is full.
func (s *Source) sayOnce(said map[string]bool, key, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if said[key] || len(said) >= maxNotes {
		return
	}
	said[key] = true
	fmt.Fprintf(s.cfg.Log, "port49-inventory: source %s: %s\n", s.cfg.Name, text)
}

// TagDefaults is whether the tags of the devices' filter, and of the virtual machines', are the default the config did not write.
func (s *Source) TagDefaults() (devices, machines bool) {
	return s.cfg.TagIsDefault, s.cfg.VMTagIsDefault
}
