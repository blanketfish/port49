// Package keystatus reads a rotation's phase-out from the decision log (spec
// §10, "Phase-out has to be observable"; §12, `port49 keys status`): the key
// version each device's latest validated exchange used, which devices are
// still on a version other than current, which inventory devices the log
// never saw, and every source whose packets validated against nothing. It
// reads no secret.
package keystatus

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/logdevice"
	"github.com/blanketfish/port49/internal/platform"
)

// Device is an inventory device and the key_ref it is assigned.
type Device struct {
	Name, KeyRef string
	Addresses    []netip.Addr
	// Refused is why port49d refuses the device or has it in quarantine, "" for
	// one it serves. No login works there, so the report asks for none.
	Refused string
}

// Version is one key version, as port49d.yaml declares it at the report's
// Now: "current", "accept", or "retired" (listed retired, or past RetireAt).
type Version struct {
	Number   int
	State    string
	RetireAt time.Time
}

// Key is one key_ref's versions.
type Key struct {
	Ref      string
	Versions []Version
}

// Options bound the report. A zero From reads every record.
type Options struct {
	From, Now time.Time
	// TLS is the inventory devices with no key to phase out. One may have used
	// a key before, and may not have connected over TLS yet.
	TLS []Device
}

// Row is one key version: the devices whose latest validated exchange used
// it, and when the latest of those was.
type Row struct {
	KeyRef   string
	Version  int
	State    string
	RetireAt time.Time
	Devices  []string
	Last     time.Time
}

// Source is every unvalidated packet from one source address under one
// diagnosis.
type Source struct {
	Source, Device, KeyRef, Diagnosis string
	Version, Attempts                 int
	Last                              time.Time
}

// Report is the rotation's state as the log shows it.
type Report struct {
	Rows    []Row
	Unseen  []Device
	Sources []Source
	// Unclear is what the log does not say of the records it hides a part of
	// the name in, one for each reason. Every key version such a record used
	// counts as in use until each device it may be from is known to have used
	// a key since.
	Unclear []Unclear
	// Marks is what the inventory says of a device in Rows: that it does not
	// hold it, has it on TLS, or that port49d refuses it.
	Marks map[string]string
	// Old is each device known to be on a version that is not current, but for
	// those the inventory has on TLS, which OldTLS counts, and those port49d
	// refuses, which need that fixed before a new key helps.
	Old    []string
	OldTLS int
	// Unnamed is whether a version that is not current counts as in use by a
	// device the log doesn't identify, where no login settles it.
	Unnamed bool
	// Refused is the inventory devices port49d refuses, one for each reason.
	Refused []Refusal
	// Warnings is what the caller could not read of the logs, a sentence or
	// two each, for Write to print.
	Warnings []string
}

// Refusal is the devices port49d refuses for one reason. A name is followed by
// neverSeen where the log shows no key that the device used.
type Refusal struct {
	Why     string
	Devices []string
}

// LogIn is each device whose key version the log does not settle, once and in
// order: one never seen in it, and one that an unclear record may be from. A
// login to each settles it. One that port49d refuses is not among them.
func (r Report) LogIn() []string {
	var all []string
	for _, d := range r.Unseen {
		all = append(all, d.Name)
	}
	for _, u := range r.Unclear {
		all = append(all, u.Devices...)
	}
	slices.Sort(all)
	return slices.Compact(all)
}

// Unclear is the records the log does not settle for one reason.
type Unclear struct {
	Why string
	// Records is the devices each may be from, "A or B"; under identified, the
	// record's own name and address.
	Records []string
	// Devices is each device that settles them by using a key again.
	Devices []string
}

const (
	alike      = "cannot be told apart in the log"
	elsewhere  = "logged from an address that is not theirs in the inventory"
	otherName  = "logged from its address under another name"
	identified = "logged by a device that was since removed, or renamed and given a new address"
)

// setToTLS marks a device whose transport in the inventory is tls.
const setToTLS = "set to TLS in the inventory"

// byPort49d marks a device that port49d refuses.
const byPort49d = "refused by port49d"

const neverSeen = " (never seen in the log)"

type latest struct {
	ref     string
	version int
	at      time.Time
}

// Infer builds the report. A quarantined device's records are not a key
// matter and are left out of Sources.
func Infer(recs []decision.Record, devices []Device, keys []Key, opt Options) Report {
	byAddr := map[netip.Addr]string{}
	for _, d := range devices {
		for _, a := range d.Addresses {
			byAddr[a] = d.Name
		}
	}
	// A device now on TLS may have sent an old record too.
	var known []logdevice.Device
	for _, d := range devices {
		known = append(known, logdevice.Device{Name: d.Name, Addresses: d.Addresses})
	}
	tls := map[string]bool{}
	for _, d := range opt.TLS {
		known = append(known, logdevice.Device{Name: d.Name, Addresses: d.Addresses})
		tls[d.Name] = true
	}
	refused := map[string]bool{}
	for _, d := range slices.Concat(devices, opt.TLS) {
		refused[d.Name] = d.Refused != ""
	}
	finder := logdevice.New(known, recs)
	last := map[string]latest{}
	// A record no one device is known to have sent is kept by its version:
	// none replaces another, as a device that moved on and one that did not
	// look alike.
	type unclearKey struct {
		among, ref string
		version    int
		// logged is the record's name and address, where a device outside among
		// may have sent it too.
		logged string
	}
	type unclearUse struct {
		among []string
		why   string
		at    time.Time
	}
	unclear := map[unclearKey]unclearUse{}
	type srcKey struct{ source, diag string }
	srcs := map[srcKey]*Source{}
	for _, r := range recs {
		if !opt.From.IsZero() && r.TS.Before(opt.From) {
			continue
		}
		if r.Event == decision.EventUnvalidated && r.Unvalidated != nil {
			u := r.Unvalidated
			if u.Diagnosis == "device_quarantined" {
				continue
			}
			k := srcKey{u.Source, u.Diagnosis}
			s, ok := srcs[k]
			if !ok {
				s = &Source{Source: u.Source, Diagnosis: u.Diagnosis, KeyRef: u.KeyRef}
				if r.Device != nil && r.Device.Name != "" {
					s.Device = r.Device.Name
				} else if a, err := netip.ParseAddr(u.Source); err == nil {
					s.Device = byAddr[a]
				}
				srcs[k] = s
			}
			s.Attempts++
			if r.TS.After(s.Last) {
				s.Last = r.TS
				if u.Version > 0 {
					s.Version = u.Version
				}
			}
			continue
		}
		// An unvalidated record is never a version in use, whatever else it
		// carries.
		if r.Event == decision.EventUnvalidated || r.Device == nil || r.Device.Name == "" || r.Device.KeyVersion == 0 {
			continue
		}
		name, among, others := finder.Find(r)
		if len(among) > 0 || others {
			why := alike
			if len(among) == 1 {
				why = otherName
				if finder.Logged(among[0]) == r.Device.Name {
					why = elsewhere
				}
			}
			k := unclearKey{among: strings.Join(among, "\x00"), ref: r.Device.KeyRef, version: r.Device.KeyVersion}
			if others {
				k.logged = r.Device.Name
				if r.Device.Address != "" {
					k.logged += " at " + r.Device.Address
				}
			}
			if u, ok := unclear[k]; !ok || r.TS.After(u.at) {
				unclear[k] = unclearUse{among, why, r.TS}
			}
			continue
		}
		if name == "" {
			name = r.Device.Name // a device the inventory does not hold
		}
		if l, ok := last[name]; !ok || r.TS.After(l.at) {
			last[name] = latest{r.Device.KeyRef, r.Device.KeyVersion, r.TS}
		}
	}
	var rep Report
	type verKey struct {
		ref     string
		version int
	}
	rows := map[verKey]int{}
	sorted := append([]Key(nil), keys...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Ref < sorted[j].Ref })
	for _, k := range sorted {
		vs := append([]Version(nil), k.Versions...)
		sort.Slice(vs, func(i, j int) bool { return vs[i].Number > vs[j].Number })
		for _, v := range vs {
			rows[verKey{k.Ref, v.Number}] = len(rep.Rows)
			rep.Rows = append(rep.Rows, Row{KeyRef: k.Ref, Version: v.Number, State: v.State, RetireAt: v.RetireAt})
		}
	}
	type rowName struct {
		row  int
		name string
	}
	listed := map[rowName]bool{} // two records under one name are one line's
	use := func(name string, l latest) {
		i, ok := rows[verKey{l.ref, l.version}]
		if !ok {
			// A version the log names and port49d.yaml no longer declares.
			i = len(rep.Rows)
			rows[verKey{l.ref, l.version}] = i
			rep.Rows = append(rep.Rows, Row{KeyRef: l.ref, Version: l.version, State: "undeclared"})
		}
		if n := (rowName{i, name}); !listed[n] {
			listed[n] = true
			rep.Rows[i].Devices = append(rep.Rows[i].Devices, name)
		}
		if l.at.After(rep.Rows[i].Last) {
			rep.Rows[i].Last = l.at
		}
	}
	held := map[string]bool{}
	for _, d := range devices {
		held[d.Name] = true
	}
	rep.Marks = map[string]string{}
	oldTLS := &names{}
	for _, name := range slices.Sorted(maps.Keys(last)) {
		use(name, last[name])
		onTLS := tls[name]
		switch {
		case onTLS:
			rep.Marks[name] = setToTLS
		// A name with a part hidden may be a device's that the inventory holds.
		case !held[name] && !strings.Contains(name, platform.Redacted):
			rep.Marks[name] = "not in the inventory"
		}
		if refused[name] {
			rep.Marks[name] = strings.TrimPrefix(rep.Marks[name]+", "+byPort49d, ", ")
		}
		l := last[name]
		switch {
		case rep.Rows[rows[verKey{l.ref, l.version}]].State == "current":
		case onTLS:
			oldTLS.add(name)
		case refused[name]: // Refused says what it needs first
		default:
			rep.Old = append(rep.Old, name)
		}
	}
	maybe := map[string]bool{}
	records, logins := map[string]*names{}, map[string]*names{} // by reason
	// say is why a record is unclear, and which of login settle it: one that
	// port49d refuses can't. Whether any is left is the answer.
	say := func(why, record string, login []string) bool {
		login = slices.DeleteFunc(slices.Clone(login), func(n string) bool { return refused[n] })
		if records[why] == nil {
			records[why], logins[why] = &names{}, &names{}
		}
		records[why].add(record)
		logins[why].add(login...)
		return len(login) > 0
	}
	// renamed is each of devices that may have sent a record of at under a name
	// it has no more: one the inventory changed after it and that has used no key
	// since, then one never seen under its own name. A device seen under its
	// own name by then, and not changed since, was another one all along.
	renamed := func(devices []Device, at time.Time) []string {
		var changed, never []string
		for _, d := range devices {
			l, seen := last[d.Name]
			switch {
			case !seen:
				never = append(never, d.Name)
			case !l.at.After(at) && finder.ChangedAfter(d.Name, at):
				changed = append(changed, d.Name)
			}
		}
		return append(changed, never...)
	}
	for _, k := range slices.SortedFunc(maps.Keys(unclear), func(a, b unclearKey) int {
		return cmp.Or(cmp.Compare(a.among, b.among), cmp.Compare(a.ref, b.ref), cmp.Compare(a.version, b.version),
			cmp.Compare(a.logged, b.logged))
	}) {
		u := unclear[k]
		// Of those that used no key since, a login settles the record only for
		// one that still uses a key.
		login, onTLS := &names{}, &names{}
		for _, n := range u.among {
			switch {
			case last[n].at.After(u.at):
			case tls[n]:
				onTLS.add(n)
			default:
				login.add(n)
			}
		}
		from := u.among // the devices the version is shown as used by
		if len(login.list) == 0 {
			from = onTLS.list
		}
		fits := len(from) > 0
		// Where another device may have sent it, each that may have been
		// renamed since counts too. An unknown sender holds back no version
		// that is current.
		i, declared := rows[verKey{k.ref, k.version}]
		current := declared && rep.Rows[i].State == "current"
		unknown := k.logged != "" && !current
		if fits && len(login.list) == 0 {
			rep.Marks[strings.Join(from, " or ")] = setToTLS
			if !current {
				oldTLS.add(from...)
			}
		}
		if unknown {
			login.add(renamed(devices, u.at)...)
		}
		if !fits {
			// No login is asked of a device on TLS, but it may be the sender.
			if len(login.list) > 0 || unknown && (len(devices) == 0 || len(renamed(opt.TLS, u.at)) > 0) {
				use(k.logged, latest{k.ref, k.version, u.at})
				if !say(identified, k.logged, login.list) {
					rep.Unnamed = true
				}
			}
			continue // each device it may be from has used a key since
		}
		for _, n := range u.among {
			maybe[n] = true
		}
		// One device's latest use, of this version, is not a second device.
		l, seen := last[from[0]]
		if len(from) > 1 || !seen || l.ref != k.ref || l.version != k.version {
			use(strings.Join(from, " or "), latest{k.ref, k.version, u.at})
		}
		say(u.why, strings.Join(u.among, " or "), login.list)
	}
	rep.OldTLS = len(oldTLS.list)
	for _, why := range []string{alike, otherName, elsewhere, identified} {
		if records[why] != nil {
			rep.Unclear = append(rep.Unclear, Unclear{why, records[why].list, logins[why].list})
		}
	}
	refusals := map[string][]string{}
	for _, d := range devices {
		_, seen := last[d.Name]
		unseen := !seen && !maybe[d.Name]
		switch {
		case d.Refused != "" && unseen:
			refusals[d.Refused] = append(refusals[d.Refused], d.Name+neverSeen)
		case d.Refused != "":
			refusals[d.Refused] = append(refusals[d.Refused], d.Name)
		case unseen:
			rep.Unseen = append(rep.Unseen, d)
		}
	}
	for _, d := range opt.TLS { // one on TLS uses no key, so the log never shows one
		if d.Refused != "" {
			refusals[d.Refused] = append(refusals[d.Refused], d.Name)
		}
	}
	for _, why := range slices.Sorted(maps.Keys(refusals)) {
		slices.Sort(refusals[why])
		rep.Refused = append(rep.Refused, Refusal{why, refusals[why]})
	}
	sort.Slice(rep.Unseen, func(i, j int) bool { return rep.Unseen[i].Name < rep.Unseen[j].Name })
	for _, s := range srcs {
		rep.Sources = append(rep.Sources, *s)
	}
	sort.Slice(rep.Sources, func(i, j int) bool {
		if !rep.Sources[i].Last.Equal(rep.Sources[j].Last) {
			return rep.Sources[i].Last.After(rep.Sources[j].Last)
		}
		return rep.Sources[i].Source < rep.Sources[j].Source
	})
	return rep
}

// names is a list of names, each once.
type names struct {
	list []string
	seen map[string]bool
}

func (l *names) add(ns ...string) {
	if l.seen == nil {
		l.seen = map[string]bool{}
	}
	for _, n := range ns {
		if !l.seen[n] {
			l.seen[n] = true
			l.list = append(l.list, n)
		}
	}
}

const most = 10 // names on a line that list does not cut

// list is names on a line: the first ten, and how many more there are.
func list(names []string) string {
	if len(names) <= most {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:most], ", "), len(names)-most)
}

// Write prints the report as spec §10 shows it.
func (r Report) Write(w io.Writer, now time.Time) {
	fmt.Fprintf(w, "%-12s %7s  %-10s %7s  %s\n", "KEY_REF", "VERSION", "STATE", "DEVICES", "LAST OLD-KEY USE")
	prev := ""
	for _, row := range r.Rows {
		ref := row.KeyRef
		if ref == prev {
			ref = ""
		}
		prev = row.KeyRef
		lastUse := "—"
		stalled := row.State != "current" && len(row.Devices) > 0
		if stalled {
			lastUse = ago(now, row.Last)
		}
		line := fmt.Sprintf("%-12s %7d  %-10s %7d  %s", ref, row.Version, row.State, len(row.Devices), lastUse)
		if stalled {
			// Every device is named, since somebody has to go to it. A record
			// whose device is unknown sends nobody anywhere, so those are cut.
			var named, unknown []string
			for _, n := range row.Devices {
				switch {
				case strings.Contains(n, platform.Redacted):
					unknown = append(unknown, n)
				case r.Marks[n] != "":
					named = append(named, n+" ("+r.Marks[n]+")")
				default:
					named = append(named, n)
				}
			}
			if len(unknown) > 0 {
				named = append(named, list(unknown))
			}
			line += "   ⚠ rotation not finished: " + strings.Join(named, ", ")
			if !row.RetireAt.IsZero() {
				line += fmt.Sprintf(" (retire_after %s)", row.RetireAt.AddDate(0, 0, -1).Format("2006-01-02"))
			}
		}
		fmt.Fprintln(w, line)
	}
	if len(r.Unseen) > 0 {
		names := make([]string, len(r.Unseen))
		for i, d := range r.Unseen {
			names[i] = d.Name
		}
		fmt.Fprintf(w, "never seen in the log: %s\n", strings.Join(names, ", "))
	}
	if len(r.Refused) > 0 {
		fmt.Fprintf(w, "%s, so a login through port49 can't work there:\n", byPort49d)
		for _, f := range r.Refused {
			fmt.Fprintf(w, "  %s: %s\n", strings.Join(f.Devices, ", "), f.Why)
		}
		fmt.Fprintln(w, "  Fix that first, then run this again. Don't retire a key that one of them may still have.")
	}
	for _, u := range r.Unclear {
		fmt.Fprintf(w, "%s: %s\n  The log hides a part of the name there, so the key version used counts as in use.", u.Why,
			list(u.Records))
		if len(u.Devices) > 0 {
			cut := ""
			if len(u.Devices) > most {
				cut = " (--list prints every one)"
			}
			fmt.Fprintf(w, " To settle it, log in once to each of these: %s%s. Then run this again with the new log added.",
				list(u.Devices), cut)
		}
		fmt.Fprintln(w)
	}
	if slices.ContainsFunc(r.Rows, func(row Row) bool { return row.State != "current" }) {
		fmt.Fprintln(w, "This is only what the logs you passed show. Pass every port49d's log, rotated files too, from "+
			"before the rotation began.")
	}
	for _, warning := range r.Warnings {
		fmt.Fprintln(w, warning)
	}
	if len(r.Sources) == 0 {
		return
	}
	fmt.Fprintf(w, "\nUNVALIDATED SOURCES\n%-15s %-12s %-12s %8s  %-9s %s\n", "SOURCE", "DEVICE", "KEY_REF",
		"ATTEMPTS", "LAST", "DIAGNOSIS")
	for _, s := range r.Sources {
		dev, ref := s.Device, s.KeyRef
		if dev == "" {
			dev = "—"
		}
		if ref == "" {
			ref = "—"
		}
		fmt.Fprintf(w, "%-15s %-12s %-12s %8d  %-9s %s\n", s.Source, dev, ref, s.Attempts, ago(now, s.Last),
			Describe(s.Diagnosis, s.Version))
	}
}

// Describe is a diagnosis as the report words it (spec §10).
func Describe(diagnosis string, version int) string {
	switch diagnosis {
	case "matches_retired":
		return fmt.Sprintf("matches retired v%d", version)
	case "no_known_key_matches":
		return "no known key matches"
	case "unadmitted_source":
		return "unadmitted source"
	case "not_tacacs":
		return "not TACACS+ (header invalid)"
	case "unencrypted_refused":
		return "unencrypted — refused"
	case "malformed_after_validation":
		return "malformed after validation"
	case "admission_refused":
		return "in inventory, admission refused"
	case "admission_withdrawn":
		return "admission withdrawn on an open connection"
	}
	return diagnosis
}

func ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}
