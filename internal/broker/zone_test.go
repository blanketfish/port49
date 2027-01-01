package broker

import (
	"context"
	"net/netip"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
)

// An address whose zone is not an interface name is left out of every answer
// to a client, as if the device had none; the device is served as before, and
// the next address of a device that has one is given instead.
func TestAnAddressWithAZoneThatIsNoInterfaceNameIsNotGivenToAClient(t *testing.T) {
	f := newFixtureWithDevices(t, 8,
		admission.Device{Name: "zoned", Platform: "arista_eos", Addresses: []netip.Addr{netip.MustParseAddr("fe80::1%x;id")}},
		admission.Device{Name: "second", Platform: "arista_eos", Addresses: []netip.Addr{
			netip.MustParseAddr("fe80::2%a b"), netip.MustParseAddr("10.9.9.9")}},
		admission.Device{Name: "plain", Platform: "arista_eos", Addresses: []netip.Addr{netip.MustParseAddr("fe80::3%eth0.100")}})
	resp := decodeMint(t, f.post(context.Background(), f.state(f.alice), `{"devices":["zoned","second","plain","leaf1"]}`, ""))
	got := map[string]string{}
	for _, it := range resp.Results {
		if it.Verdict != "permit" || it.Login == "" {
			t.Fatalf("%+v", it)
		}
		got[it.Device] = it.Address
	}
	want := map[string]string{"zoned": "", "second": "10.9.9.9", "plain": "fe80::3%eth0.100", "leaf1": "172.100.100.11"}
	for d, a := range want {
		if got[d] != a {
			t.Errorf("%s: address %q, want %q", d, got[d], a)
		}
	}
}
