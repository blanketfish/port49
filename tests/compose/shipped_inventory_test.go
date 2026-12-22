package compose

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/bundle"
)

// noDevices is "" when the inventory file at path loads and lists no device, and else the reason it does not.
func noDevices(path string) string {
	inv, err := bundle.LoadInventory(path)
	if err != nil {
		return "does not load: " + err.Error()
	}
	if len(inv.Devices) != 0 {
		return "lists a device (" + inv.Devices[0].Name + ")"
	}
	return ""
}

// The install page says to leave the device list empty until a device's own page adds it. A trial device left in the
// shipped file is refused as a 100% removal at the first edit, so the file lists none.
func TestTheShippedInventoryListsNoDevice(t *testing.T) {
	if why := noDevices(filepath.Join("..", "..", "deploy", "compose", "config", "inventory.yaml")); why != "" {
		t.Fatalf("deploy/compose/config/inventory.yaml %s: the install page tells people to leave it empty", why)
	}
}

func TestTheNoDeviceCheckCatchesADevice(t *testing.T) {
	dir := t.TempDir()
	for body, want := range map[string]string{
		"devices: []\n": "",
		"devices:\n  - {name: smoke1, platform: arista_eos, addresses: [172.30.49.1]}\n": "lists a device (smoke1)",
		"devices: [": "does not load",
	} {
		p := filepath.Join(dir, "inventory.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := noDevices(p); !strings.Contains(got, want) || (want == "") != (got == "") {
			t.Errorf("%q: got %q, want %q", body, got, want)
		}
	}
}
