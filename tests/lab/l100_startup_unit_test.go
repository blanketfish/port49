//go:build lab

package lab

import (
	"os"
	"strings"
	"testing"
)

// The router L100 starts from has never had AAA: break-glass and SSH, and no `aaa` or TACACS+ line. A startup file with one
// would make the first paste not the first AAA the router sees, and every cell would measure something else.
func TestL100StartupFilesHoldNoAAA(t *testing.T) {
	for _, f := range []string{"configs/l100-xrd-startup.cfg", "configs/l100-nxos-startup.cfg"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, ln := range strings.Split(string(b), "\n") {
			line := strings.TrimSpace(ln)
			if strings.HasPrefix(line, "!") {
				continue
			}
			for _, bad := range []string{"aaa ", "tacacs", "feature tacacs"} {
				if strings.Contains(strings.ToLower(line), bad) {
					t.Errorf("%s holds AAA: %s", f, line)
				}
			}
		}
		if !strings.Contains(string(b), "username breakglass") {
			t.Errorf("%s has no break-glass account", f)
		}
		if strings.Contains(f, "xrd") && !strings.Contains(string(b), "ssh server v2") {
			t.Errorf("%s has no SSH server", f)
		}
	}
}

// The topology names the staged startup file and the lab's node address, and the image the older XR rows use.
func TestL100XRTopologyUsesItsOwnStartupFile(t *testing.T) {
	b, err := os.ReadFile("topologies/l100-xrd261.clab.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"../configs/l100-xrd-startup.cfg", "172.100.100.61", "port49lab/xrd-control-plane:26.1.1", "xrd1:"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the topology lacks %q", want)
		}
	}
}

// Each NX-OS topology names the image of its selector and the staged startup file.
func TestL100NXOSTopologiesUseTheirOwnStartupFile(t *testing.T) {
	for sel, img := range map[string]string{"nxos106": "10.6.2.F", "nxos": "10.4.2.F"} {
		b, err := os.ReadFile("topologies/l100-" + sel + ".clab.yml")
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"../configs/l100-nxos-startup.cfg", "172.100.100.31", "cisco_n9kv:9300v64-" + img, "nx1:"} {
			if !strings.Contains(string(b), want) {
				t.Errorf("%s: the topology lacks %q", sel, want)
			}
		}
	}
}
