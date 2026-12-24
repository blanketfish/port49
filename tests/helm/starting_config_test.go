package helm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
)

// The chart ships the policy and the inventory its install guide starts from, so a reader does not edit the systemd
// ones. Both must load as shipped, the policy names the newest platform set and the key file the chart mounts, and
// the guide copies these two files.
func TestTheChartsStartingPolicyAndInventoryLoadAsShipped(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pol := read(t, "deploy/helm/port49/examples/policy.yaml")
	inv, err := admission.LoadFile(write("inventory.yaml", read(t, "deploy/helm/port49/examples/inventory.yaml")))
	if err != nil {
		t.Fatalf("inventory.yaml does not load: %v", err)
	}
	p, err := policy.Load(write("policy.yaml", pol), policy.Env{Devices: inv.Devices, InventoryKeyGroups: inv.KeyGroups})
	if err != nil {
		t.Fatalf("policy.yaml does not load: %v", err)
	}
	if p == nil {
		t.Fatal("policy.yaml loaded as nothing")
	}
	for _, want := range []string{"platform_set: " + platform.DefaultSet, `"file:/run/port49/keys/core_v1"`} {
		if !strings.Contains(pol, want) {
			t.Errorf("policy.yaml lacks %s", want)
		}
	}
	if strings.Contains(pol, "/etc/port49/keys") {
		t.Error("policy.yaml names a key under /etc/port49/keys, which is where systemd keeps them, not the chart")
	}
	readme := read(t, "deploy/helm/port49/README.md")
	for _, want := range []string{"cp deploy/helm/port49/examples/policy.yaml deploy/helm/port49/examples/inventory.yaml ."} {
		if !strings.Contains(readme, want) {
			t.Errorf("the chart's README does not say %q", want)
		}
	}
	if strings.Contains(readme, "deploy/systemd/config/policy.yaml") {
		t.Error("the chart's README still sends a Helm reader to the systemd policy")
	}
}
