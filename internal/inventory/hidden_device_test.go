package inventory

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/plainwords"
)

// knowsFleet is a memSource that keeps what the syncer says is published.
type knowsFleet struct {
	*memSource
	fleet []admission.Device
	ok    bool
}

func (k *knowsFleet) PublishedAnywhere(devices []admission.Device, ok bool) {
	k.fleet, k.ok = devices, ok
}

func hiddenDevice(name, address, cause string) admission.Withheld {
	return admission.Withheld{Device: admission.Device{Name: name, Addresses: []netip.Addr{netip.MustParseAddr(address)}},
		Fields: []string{"platform"}, Permissions: []string{"dcim.platform"}, Product: "NetBox", Cause: cause}
}

// A new switch whose platform the token can't see, and a stolen device removed in the same edit: the switch waits, the stolen one is gone.
func TestADeviceThatItsSourceLeavesOutIsNamedAndCounted(t *testing.T) {
	rig, _, _, _ := twoSources(t)
	k := &knowsFleet{memSource: rig.src}
	rig.s.Sources[0] = k
	rig.s.Bounds = map[string]int{"a": 100}
	if rig.sync(t); k.ok {
		t.Error("the source is told of an inventory before there is one")
	}
	rig.sync(t)
	if n := len(rig.s.Current().Inv.Devices); !k.ok || len(k.fleet) != n {
		t.Errorf("the source knows %d of %d published devices", len(k.fleet), n)
	}
	rig.out.Reset()
	stolen := rig.src.inv.Devices[0].Name
	rig.src.inv = admission.Inventory{Devices: rig.src.inv.Devices[1:], Withheld: []admission.Withheld{hiddenDevice("sw-junos-1", "10.0.0.77", "")}}
	res := rig.sync(t)
	names := func() (out []string) {
		for _, d := range rig.s.Current().Inv.Devices {
			out = append(out, d.Name)
		}
		return out
	}
	if res.Outcome != OutcomePublished || slices.Contains(names(), stolen) || slices.Contains(names(), "sw-junos-1") ||
		slices.Contains(rig.s.Current().Doc.Sources["a"], "sw-junos-1") {
		t.Fatalf("%+v %v", res, names())
	}
	if h, l := testutil.ToFloat64(rig.s.Metrics.DevicesHidden), testutil.ToFloat64(rig.s.Metrics.LeftOut); h != 1 || l != 1 {
		t.Errorf("hidden %v, left out %v", h, l)
	}
	const line = "source a: 1 device is left out, because the token can't see its platform: sw-junos-1. Its logins through port49 fail. The " +
		"token's user may not see every platform: in NetBox, widen the permission on dcim.platform so that it covers this one. The other devices go on as usual"
	if n := strings.Count(rig.out.String(), line); n != 1 {
		t.Errorf("said %d times:\n%s", n, rig.out)
	}
	if words := plainwords.Find(line); len(words) > 0 {
		t.Errorf("says %q", words)
	}
	// Said once, and kept while the source fails.
	rig.out.Reset()
	if rig.sync(t); rig.out.Len() != 0 {
		t.Errorf("said again: %s", rig.out)
	}
	rig.src.err = errors.New("a is down")
	if rig.sync(t); testutil.ToFloat64(rig.s.Metrics.DevicesHidden) != 1 {
		t.Error("the gauge went down with the source")
	}
	// A check that failed is another line, with the reason.
	rig.src.err, rig.src.inv.Withheld = nil, []admission.Withheld{hiddenDevice("sw-1", "10.0.0.78", "HTTP 500"), hiddenDevice("sw-2", "10.0.0.79", "HTTP 500")}
	rig.out.Reset()
	if rig.sync(t); !strings.Contains(rig.out.String(), "source a: 2 devices are left out, because port49 couldn't check whether the token can see their "+
		"platform (HTTP 500): sw-1, sw-2. Their logins through port49 fail. port49 checks again at each sync") {
		t.Errorf("%s", rig.out)
	}
	rig.src.inv.Withheld = nil
	if rig.sync(t); testutil.ToFloat64(rig.s.Metrics.DevicesHidden) != 0 {
		t.Error("the gauge stays up")
	}
}

// A device left out is still a device: its name or address in another source is refused, as if it were there.
func TestADeviceLeftOutCountsForDuplicates(t *testing.T) {
	for name, c := range map[string]struct {
		out     admission.Withheld
		refused string
	}{
		"its name":    {hiddenDevice("leaf-b", "10.0.0.77", ""), "leaf-b (source a; source b, #0)"},
		"its address": {hiddenDevice("sw-1", "10.0.0.77", ""), "10.1.0.1 (sw-1, source a; leaf-b, source b, #0)"},
		// A patch panel with a platform that port49 couldn't check is left out in any case, and was never compared.
		"not checked, no platform": {hiddenDevice("leaf-b", "10.0.0.77", "HTTP 500"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			rig, b, _, _ := twoSources(t)
			b.inv.Devices[0].Name = "leaf-b"
			rig.sync(t)
			if name == "its address" {
				c.out.Device.Addresses = b.inv.Devices[0].Addresses
			}
			rig.src.inv.Withheld = []admission.Withheld{c.out}
			if res := rig.sync(t); (res.Outcome == OutcomeRefused) != (c.refused != "") || !strings.Contains(res.Reason, c.refused) {
				t.Errorf("%+v", res)
			}
		})
	}
}

// A device left out for a hidden field has a held device's old address: port49 takes it for the held one, so the page comes.
func TestADeviceItsSourceLeavesOutClaimsAHeldAddress(t *testing.T) {
	rig := newHoldRig(t, 4)
	rig.fourAway()
	rig.sync(t)
	rig.src.inv.Withheld = []admission.Withheld{hiddenDevice("edge-09", "10.0.0.1", "")}
	res := rig.sync(t)
	if !slices.Equal(res.Claims, []AddressClaim{{Address: "10.0.0.1", Device: "leaf-01", ClaimedBy: "edge-09"}}) ||
		testutil.ToFloat64(rig.s.Metrics.AddressesClaimed) != 1 || testutil.ToFloat64(rig.s.Metrics.DevicesHidden) != 1 {
		t.Fatalf("%+v", res)
	}
}

// After a lost state_dir the devices left out may have been in service, and the line says so. With an inventory they are new.
func TestTheLineSaysWhenNobodyKnowsWhatWasServed(t *testing.T) {
	const one, more = "port49-inventory has no earlier inventory, so this one may have worked until now", "so some of these may have worked until now"
	for n, want := range map[int]string{1: one, 2: more} {
		rig, _, _, _ := twoSources(t)
		rig.src.inv.Withheld = []admission.Withheld{hiddenDevice("sw-1", "10.0.0.78", "HTTP 500"), hiddenDevice("sw-2", "10.0.0.79", "HTTP 500")}[:n]
		if rig.sync(t); !strings.Contains(rig.out.String(), want) {
			t.Errorf("%d: %s", n, rig.out)
		}
		rig.out.Reset()
		rig.src.inv.Withheld = []admission.Withheld{hiddenDevice("sw-3", "10.0.0.80", "HTTP 500")}
		if rig.sync(t); !strings.Contains(rig.out.String(), "sw-3") || strings.Contains(rig.out.String(), "worked until now") {
			t.Errorf("%d, with an inventory: %s", n, rig.out)
		}
	}
}
