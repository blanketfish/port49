package keystatus

import (
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/platform"
)

// Over many small random fleets, a version that is the last one some device used is never shown as
// unused: somebody retires it then. The devices are on tcp or TLS, with names that the log hides a part
// of or not, and some were renamed, renumbered or both since. The log may have the inventory's change or
// not. Every record has its address, and no address changed hands: without either, the log can't say.
func TestARandomFleetNeverFreesAKeyInUse(t *testing.T) {
	const fleets = 20000
	rnd := rand.New(rand.NewSource(135))
	keys := []Key{{Ref: "prod_key", Versions: []Version{{Number: 2, State: "current"}, {Number: 1, State: "accept"}}}}
	inUse := 0
	for f := range fleets {
		var tcp, tls []Device
		var recs, after []decision.Record
		var about []string
		held := false // a device's last use was version 1
		use := func(to *[]decision.Record, at time.Time, name, nas string, version int) {
			r := validated(at, platform.HideSecrets(name), version)
			r.Device.Address = nas
			*to = append(*to, r)
		}
		for i := range 1 + rnd.Intn(4) {
			name := func(new string) string {
				if rnd.Intn(3) == 0 {
					return fmt.Sprintf("%sleaf-%d", new, i)
				}
				return fmt.Sprintf("Key West %s%d", new, i)
			}
			was, wasAt := name(""), fmt.Sprintf("10.0.0.%d", i+1)
			is, isAt := was, wasAt
			if rnd.Intn(2) == 0 {
				is = name("9")
			}
			if rnd.Intn(2) == 0 {
				isAt = fmt.Sprintf("10.0.9.%d", i+1)
			}
			last := 0
			moved := t0.Add(-time.Duration(60+rnd.Intn(60)) * time.Minute)
			if rnd.Intn(5) > 0 {
				last = 1 + rnd.Intn(2)
				use(&recs, moved.Add(-time.Duration(1+rnd.Intn(60))*time.Minute), was, wasAt, last)
			}
			if (is != was || isAt != wasAt) && rnd.Intn(2) == 0 {
				kind := "device_added"
				if is == was {
					kind = "address_added"
				}
				recs = append(recs, decision.Record{TS: moved, Event: decision.EventInventoryChange,
					Device: &decision.Device{Name: platform.HideSecrets(is)}, Change: &decision.Change{Kind: kind, Address: isAt}})
			}
			if rnd.Intn(3) == 0 {
				last = 1 + rnd.Intn(2)
				use(&recs, moved.Add(time.Duration(1+rnd.Intn(50))*time.Minute), is, isAt, last)
			}
			held = held || last == 1
			d := Device{Name: is, KeyRef: "prod_key", Addresses: []netip.Addr{netip.MustParseAddr(isAt)}}
			on := "tcp"
			if rnd.Intn(2) == 0 {
				on = "TLS"
				tls = append(tls, d)
			} else {
				tcp = append(tcp, d)
				use(&after, t0.Add(time.Minute), is, isAt, 2)
			}
			about = append(about, fmt.Sprintf("%s %s at %s, was %s at %s, last used version %d", on, is, isAt, was, wasAt, last))
		}
		rnd.Shuffle(len(recs), func(i, j int) { recs[i], recs[j] = recs[j], recs[i] })
		opt := Options{Now: t0, TLS: tls}
		if held {
			inUse++
			if rep := Infer(recs, tcp, keys, opt); len(rep.Rows[1].Devices) == 0 {
				t.Fatalf("fleet %d: version 1 shows as unused:\n%s", f, strings.Join(about, "\n"))
			}
		}
		// Once each device on tcp has used the new key, nothing more is asked for, and only a device on TLS
		// can hold the old version, or a whole name that is marked as no device's now.
		rep := Infer(append(recs, after...), tcp, keys, opt)
		if login := rep.LogIn(); len(login) > 0 || len(tls) == 0 && slices.ContainsFunc(rep.Rows[1].Devices,
			func(n string) bool { return rep.Marks[n] != "not in the inventory" }) {
			t.Fatalf("fleet %d: after every login, still log in to %q, and version 1 is used by %q:\n%s", f, login,
				rep.Rows[1].Devices, strings.Join(about, "\n"))
		}
	}
	if inUse < fleets/4 {
		t.Errorf("only %d of %d fleets had version 1 in use", inUse, fleets)
	}
}
