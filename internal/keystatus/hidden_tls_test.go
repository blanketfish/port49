package keystatus

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/platform"
)

// A device set to TLS that was last seen on an old key keeps that key in use, also where the log hides
// a part of its name: it may have to go back to tcp. No login to it settles a record, since it uses no
// key over TLS, so it is never in the list of devices to log in to.
func TestATLSDeviceWhoseNameIsHiddenIsMarked(t *testing.T) {
	const tls, tls2, tcp, plain = "Key West 1", "Key West 2", "Key West 3", "leaf-1"
	hidden := platform.HideSecrets(tls)
	dev := func(name, addr string) Device {
		return Device{Name: name, KeyRef: "prod_key", Addresses: []netip.Addr{netip.MustParseAddr(addr)}}
	}
	one, two, three, four := dev(tls, "10.0.0.1"), dev(tls2, "10.0.0.2"), dev(tcp, "10.0.0.3"), dev(plain, "10.0.0.4")
	keys := []Key{{Ref: "prod_key", Versions: []Version{{Number: 2, State: "current"}, {Number: 1, State: "accept"}}}}
	at := func(ago time.Duration, name, nas string, version int) decision.Record {
		r := validated(t0.Add(-ago), name, version)
		r.Device.Address = nas
		return r
	}
	leaf := at(time.Second, plain, "10.0.0.4", 2)
	const mark = " (set to TLS in the inventory)"
	for _, c := range []struct {
		what     string
		devices  []Device
		tls      []Device
		recs     []decision.Record
		old, new string // each version's devices
		says     string
		logIn    string
		oldTLS   int
	}{
		{"from its own address", []Device{four}, []Device{one},
			[]decision.Record{leaf, at(time.Hour, hidden, "10.0.0.1", 1)},
			tls, plain, "rotation not finished: " + tls + mark, "", 1},
		{"from no address, the one name that fits", []Device{four}, []Device{one},
			[]decision.Record{leaf, at(time.Hour, hidden, "", 1)},
			tls, plain, "rotation not finished: " + tls + mark, "", 1},
		{"on the current version", []Device{four}, []Device{one},
			[]decision.Record{leaf, at(time.Hour, hidden, "10.0.0.1", 2)},
			"", tls + "," + plain, "", "", 0},
		{"from another address", []Device{four}, []Device{one},
			[]decision.Record{leaf, at(time.Hour, hidden, "10.9.9.9", 1)},
			tls, plain, "rotation not finished: " + tls + mark, "", 1},
		{"two on TLS that read alike", []Device{four}, []Device{one, two},
			[]decision.Record{leaf, at(time.Hour, hidden, "", 1)},
			tls + " or " + tls2, plain, "rotation not finished: " + tls + " or " + tls2 + mark, "", 2},
		{"two on TLS that read alike, on the current version", []Device{four}, []Device{one, two},
			[]decision.Record{leaf, at(time.Hour, hidden, "", 2)},
			"", plain + "," + tls + " or " + tls2, "", "", 0},
		{"one on tcp reads alike, and has its own address", []Device{three, four}, []Device{one},
			[]decision.Record{leaf, at(time.Hour, hidden, "10.0.0.3", 1)},
			tcp, plain, "rotation not finished: " + tcp, "", 0},
		{"it may be one on tcp, which a login settles", []Device{three, four}, []Device{one},
			[]decision.Record{leaf, at(time.Hour, hidden, "", 1)},
			tcp + " or " + tls, plain, "rotation not finished: " + tcp + " or " + tls + "\n", tcp, 0},
		{"and the one on tcp has used a key since", []Device{three, four}, []Device{one},
			[]decision.Record{leaf, at(time.Hour, hidden, "", 1), at(time.Minute, hidden, "10.0.0.3", 2)},
			tls, tcp + "," + plain, "rotation not finished: " + tls + mark, "", 1},
		// The TLS device was "Key West 2" at 10.0.9.2 when it last used version 1.
		{"renamed and renumbered since, and each on tcp has used a key since", []Device{three}, []Device{dev("new-2", "10.0.0.2")},
			[]decision.Record{at(time.Hour, hidden, "10.0.9.2", 1), at(time.Minute, hidden, "10.0.0.3", 2)},
			hidden + " at 10.0.9.2", tcp, "renamed and given a new address: " + hidden + " at 10.0.9.2", "", 0},
		{"it used the current key later, before TLS", []Device{four}, []Device{one},
			[]decision.Record{leaf, at(time.Hour, hidden, "10.9.9.9", 1), at(time.Minute, hidden, "10.0.0.1", 2)},
			"", tls + "," + plain, "", "", 0},
	} {
		for _, recs := range [][]decision.Record{c.recs, reversed(c.recs)} {
			rep := Infer(recs, c.devices, keys, Options{Now: t0, TLS: c.tls})
			if old, cur := strings.Join(rep.Rows[1].Devices, ","), strings.Join(rep.Rows[0].Devices, ","); old != c.old || cur != c.new {
				t.Errorf("%s: version 1 is used by %q and version 2 by %q, want %q and %q", c.what, old, cur, c.old, c.new)
			}
			if got := strings.Join(rep.LogIn(), ","); got != c.logIn || rep.OldTLS != c.oldTLS {
				t.Errorf("%s: log in to %q, %d on TLS, want %q and %d", c.what, got, rep.OldTLS, c.logIn, c.oldTLS)
			}
			if slices.ContainsFunc(rep.Old, func(n string) bool { return n == tls || n == tls2 }) {
				t.Errorf("%s: needs the new key: %q", c.what, rep.Old)
			}
			var out bytes.Buffer
			rep.Write(&out, t0)
			if !strings.Contains(out.String(), c.says) || c.says == "" && strings.Contains(out.String(), "not finished") {
				t.Errorf("%s: want %q in\n%s", c.what, c.says, out.String())
			}
		}
	}
}
