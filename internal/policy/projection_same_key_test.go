package policy

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
)

func sameKeyPolicy(t *testing.T, grants string) *Policy {
	t.Helper()
	var devs []admission.Device
	for i, n := range []string{"mx1", "mx2"} {
		devs = append(devs, admission.Device{Name: n, Platform: "juniper_junos",
			Addresses: []netip.Addr{netip.AddrFrom4([4]byte{10, 0, 6, byte(i + 1)})}})
	}
	p, err := parseSet([]byte(`
platform_set: 1.4.0
scopes:
  - {name: both, match: {}}
  - {name: one, match: {name: mx1}}
  - {name: two, match: {name: mx2}}
roles:
  - {name: base, privilege: readonly, permit: ["show **"]}
  - {name: red, permit: ["set snmp trap-group red targets 10.0.0.1"]}
  - {name: blue, permit: ["set snmp trap-group blue targets 10.0.0.1"]}
subjects: [{name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}]
grants:
  - {subject: s, scope: both, roles: [base]}
`+grants), Env{Devices: devs})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Two devices with two hidden values: v0.1.0 gave each device its own line, and so must we.
func TestTwoHiddenValuesOnTwoDevicesAreTwoFindings(t *testing.T) {
	p := sameKeyPolicy(t, "  - {subject: s, scope: one, roles: [red]}\n  - {subject: s, scope: two, roles: [blue]}\n")
	var got []string
	for _, f := range p.Projections(noon) {
		if f.Kind == FindingProjection {
			got = append(got, f.Message)
		}
		if strings.Contains(f.Message, "trap-group red") || strings.Contains(f.Message, "trap-group blue") {
			t.Errorf("the value shows: %s", f.Message)
		}
	}
	if len(got) != 2 || !strings.Contains(strings.Join(got, "\n"), "on 1 device: mx1") || !strings.Contains(strings.Join(got, "\n"), "on 1 device: mx2") {
		t.Errorf("want one finding for mx1 and one for mx2, got %d:\n%s", len(got), strings.Join(got, "\n"))
	}
}
