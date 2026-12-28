package inventory

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/sot"
	"github.com/blanketfish/port49/internal/sot/sottest"
)

// tlsRig is a syncer over 20 NetBox devices whose custom field
// tacacs_transport gives their transport; field sets it on device i, nil for
// emptied.
func tlsRig(t *testing.T) (rig *syncRig, nb *sottest.Server, field func(i int, v any)) {
	t.Helper()
	rig = newSyncRig(t, syncPolicy, admission.Inventory{})
	nb = sottest.New(t, "netbox-4", 20)
	nb.CustomFields = map[int]map[string]any{}
	rig.s.Sources = []Source{netboxSourceOn(t, rig, nb, "a")}
	return rig, nb, func(i int, v any) { nb.CustomFields[i] = map[string]any{"tacacs_transport": v} }
}

func netboxSourceOn(t *testing.T, rig *syncRig, nb *sottest.Server, name string) Source {
	t.Helper()
	return netboxSourceWith(t, rig, nb, name, sot.Mapping{TransportField: "custom_fields.tacacs_transport"})
}

func netboxSourceWith(t *testing.T, rig *syncRig, nb *sottest.Server, name string, m sot.Mapping) Source {
	t.Helper()
	m.Addresses.Primary = true
	src, err := sot.New(sot.Config{Name: name, Product: "netbox", URL: nb.URL, CAFile: nb.CAFile,
		Token: sot.NewSecret("t"), API: "graphql", PageSize: 50, Log: rig.out, Mapping: m})
	if err != nil {
		t.Fatal(err)
	}
	return src
}

// transports is the devices the bundle in force holds on anything but tcp.
func transports(s *Syncer) string {
	var out []string
	for _, d := range s.current.Load().Inv.Devices {
		if d.Transport != admission.TransportTCP {
			out = append(out, d.Name+"="+d.Transport)
		}
	}
	return strings.Join(out, " ")
}

func (rig *syncRig) wants(t *testing.T, step, outcome, want string) Result {
	t.Helper()
	res := rig.sync(t)
	if res.Outcome != outcome || transports(rig.s) != want {
		t.Fatalf("%s: %s (%s), transports %q, want %s and %q", step, res.Outcome, res.Reason, transports(rig.s), outcome, want)
	}
	return res
}

// A fleet moves to TLS one device at a time with no field filled on the
// rest; an emptied field refuses its device until it says tls or tcp.
func TestAnEmptiedFieldNeverMovesADeviceOffTLS(t *testing.T) {
	rig, _, field := tlsRig(t)
	one := sottest.Name(1)
	rig.wants(t, "no field filled", "published", "")
	field(1, "tls")
	rig.wants(t, "one device moved", "published", one+"=tls")
	field(1, nil)
	rig.wants(t, "emptied", "published", one+"=tls_unconfirmed")
	rig.wants(t, "still empty", "unchanged", one+"=tls_unconfirmed")
	// The state is in the bundle, so a restart keeps it.
	restarted := rig.syncer(rig.s.Key)
	restarted.VerifyKeys, restarted.Sources = rig.pubs(), rig.s.Sources
	if err := restarted.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	rig.s = restarted
	rig.wants(t, "still empty after a restart", "unchanged", one+"=tls_unconfirmed")
	field(1, "tsl")
	rig.wants(t, "a typo", "unchanged", one+"=tls_unconfirmed")
	field(1, "tls")
	rig.wants(t, "kept on TLS", "published", one+"=tls")
	field(1, "tsl")
	rig.wants(t, "a typo on TLS", "published", one+"=tls_unconfirmed")
	field(1, nil)
	rig.wants(t, "the typo emptied", "unchanged", one+"=tls_unconfirmed")
	field(1, "tcp")
	rig.wants(t, "moved on purpose", "published", "")
	field(1, nil)
	rig.wants(t, "emptied on tcp", "unchanged", "")
}

// A field deleted for the fleet is held by the safety limit, and the
// fleet stays in service.
func TestADeletedFieldIsHeldByTheSafetyLimit(t *testing.T) {
	rig, nb, field := tlsRig(t)
	var all []string
	for i := 1; i <= 20; i++ {
		field(i, "tls")
		all = append(all, sottest.Name(i)+"=tls")
	}
	rig.wants(t, "all on TLS", "published", strings.Join(all, " "))
	why := sottest.Name(2) + " was on TLS, and nothing says tls or tcp for it now. If port49-inventory.yaml changed, " +
		"put its transport and transport_field lines back as they were, and restart port49-inventory. Otherwise write tls in the device's transport field, or " +
		"tcp to move it to the TACACS+ key"
	for i := 1; i <= 3; i++ {
		field(i, nil)
	}
	res := rig.wants(t, "three emptied", "published", strings.Join(all, " "))
	if len(res.HeldRemovals) != 3 || !strings.Contains(res.HeldSummary, "The first one that the policy refuses: "+why) {
		t.Errorf("held %d: %s", len(res.HeldRemovals), res.HeldSummary)
	}
	nb.CustomFields = map[int]map[string]any{}
	res = rig.wants(t, "the field deleted", "refused", strings.Join(all, " "))
	if !strings.Contains(res.Reason, "none of the 20 device(s) has a usable transport, so nothing new is published: "+why) ||
		strings.Contains(res.Reason, "key_groups") {
		t.Errorf("the reason: %s", res.Reason)
	}
}

// The last bundle is read over every source: a device that moves to another
// source with its field empty is still one that was on TLS.
func TestADeviceThatChangesSourceKeepsItsTransport(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(20))
	rig.src.inv.Devices[0].Transport = admission.TransportTLS
	rig.src.inv.Devices[0].Addresses = []netip.Addr{netip.MustParseAddr("10.5.0.2")} // the one that NetBox gives it: a move with another address waits
	rig.wants(t, "from a file", "published", "leaf-01=tls")
	nb := sottest.New(t, "netbox-4", 1)
	rig.src.inv.Devices = rig.src.inv.Devices[1:]
	rig.s.Sources = append(rig.s.Sources, netboxSourceOn(t, rig, nb, "b"))
	rig.s.MaxRemovedPercent = 100
	// A device that moves and that the policy refuses waits, whatever the limit; what an approval takes is the record NetBox gives, which
	// is still one that was on TLS.
	res := rig.wants(t, "from NetBox", "published", "leaf-01=tls")
	if len(res.HeldRemovals) != 1 || !res.HeldRemovals[0].Has(ReasonMoved) {
		t.Fatalf("%+v", res.HeldRemovals)
	}
	if _, err := rig.s.Approve(t.Context(), "user:alice@example.com", res.HeldID, nil); err != nil {
		t.Fatal(err)
	}
	if got := transports(rig.s); got != "leaf-01=tls_unconfirmed" {
		t.Fatalf("approved: %q", got)
	}
}

// The known limit: a service that lost its state has no bundle to read, so
// the default applies.
func TestALostStateLeavesTheDefault(t *testing.T) {
	rig, _, field := tlsRig(t)
	field(1, "tls")
	rig.wants(t, "on TLS", "published", sottest.Name(1)+"=tls")
	field(1, nil)
	lost := rig.syncer(rig.s.Key)
	lost.State.Dir, lost.State.MirrorDir = rig.dir+"/state-2", ""
	lost.Sources = rig.s.Sources
	rig.s = lost
	rig.wants(t, "after a lost state", "published", "")
}

func TestTheTransportKeys(t *testing.T) {
	t.Setenv("PORT49_TEST_NETBOX_TOKEN", testToken)
	with := func(keys string) (Config, error) {
		return loadString(t, minimalConfig+strings.Replace(netboxSource, "token_secret_ref:", keys+"\n    token_secret_ref:", 1))
	}
	for keys, want := range map[string]string{
		"page_size: 500": " ",
		"transport: tcp": "tcp ",
		"transport: tls": "tls ",
		"transport_field: custom_fields.tacacs_transport":                     " custom_fields.tacacs_transport",
		"transport: tls\n    transport_field: custom_fields.tacacs_transport": "tls custom_fields.tacacs_transport",
	} {
		c, err := with(keys)
		if err != nil {
			t.Errorf("%s: %v", keys, err)
			continue
		}
		m := c.Sync[1].Mapping
		if got := m.Transport + " " + m.TransportField; got != want {
			t.Errorf("%s: %q, want %q", keys, got, want)
		}
	}
	for keys, want := range map[string]string{
		"transport: TLS":                      "transport must be tcp or tls",
		"transport_field: tacacs_transport":   "transport_field must be custom_fields.<key>",
		"transport_field: platform.slug":      "transport_field must be custom_fields.<key>",
		"transport_field: \"custom_fields.\"": "transport_field must be custom_fields.<key>",
		"map: {platform: platform.slug, transport: custom_fields.t}": "map can't set transport, it would only make a " +
			"policy attribute: use transport for the whole source, or transport_field for a custom field per device",
	} {
		if _, err := with(keys); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", keys, err)
		}
	}
	for _, key := range []string{"transport: tls", "transport_field: custom_fields.t"} {
		_, err := loadString(t, strings.Replace(minimalConfig, "path: /etc/i/inventory.yaml}",
			"path: /etc/i/inventory.yaml, "+key+"}", 1))
		if err == nil || !strings.Contains(err.Error(), "are for netbox and nautobot sources") ||
			!strings.Contains(err.Error(), "each device in the file has its own transport") {
			t.Errorf("a file source with %s: %v", key, err)
		}
	}
}
