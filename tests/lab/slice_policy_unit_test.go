//go:build lab

package lab

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
)

// The slice's policies deny two commands, and Junos is sent its rules at login and can't be told of them: a grant
// that gives that deny to a Junos device would make port49 refuse every command there. Each policy loads with the lab
// inventory and has no projection refusal; quarantine/policy.yaml is meant to be refused and stays out.
func TestTheSlicePoliciesWorkOnJunos(t *testing.T) {
	inv, err := admission.LoadFile("inventory-lab.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(inv.Devices, func(d admission.Device) bool { return d.Platform == "juniper_junos" }) {
		t.Fatal("the lab inventory has no Junos device, so this test proves nothing")
	}
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	for _, file := range []string{"slice/policy.yaml", "slice/api-policy.yaml", "slice/close-policy.yaml",
		"slice/session-policy.yaml", "l29/policy.yaml"} {
		p, err := policy.Load(filepath.FromSlash(file), policy.Env{Devices: inv.Devices, InventoryKeyGroups: inv.KeyGroups, Now: now})
		if err != nil {
			t.Errorf("%s does not load: %v", file, err)
			continue
		}
		if n := policy.ProjectionRefusals(p.Lint(now)); n != 0 {
			t.Errorf("%s: %d projection refusals on the lab inventory", file, n)
		}
	}
}
