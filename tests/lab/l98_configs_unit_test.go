package lab

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/tests/lab/labcreds"
)

// L98's routers start with no AAA at all. A startup file that carried an `aaa` or a TACACS+ line would make every cell
// measure a router that is not empty.
func TestL98StartupConfigsHaveNoAAA(t *testing.T) {
	re := regexp.MustCompile(`(?i)^\s*(aaa |no aaa |tacacs|ip tacacs|radius)`)
	for _, name := range []string{"l98-iosxe-startup.cfg", "l98-eos-startup.cfg"} {
		raw, err := os.ReadFile(filepath.Join("configs", name))
		if err != nil {
			t.Fatal(err)
		}
		hasUser := false
		for i, ln := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "!") {
				continue
			}
			if re.MatchString(ln) {
				t.Errorf("%s line %d: %q is an AAA line", name, i+1, ln)
			}
			if strings.HasPrefix(ln, "username "+labcreds.BreakglassUser+" ") {
				hasUser = true
			}
			for _, b := range []byte(ln) {
				if b > 0x7e {
					t.Errorf("%s line %d is not ASCII", name, i+1)
				}
			}
		}
		if !hasUser {
			t.Errorf("%s has no break-glass account", name)
		}
	}
}

func TestL98EmptyConfig(t *testing.T) {
	ok := "Building configuration...\nhostname xe1\n!\nusername breakglass privilege 15 secret 9 <hash>\nline vty 0 4\n login local\n"
	if good, why := l98EmptyConfig(ok); !good {
		t.Errorf("an empty router: %s", why)
	}
	for name, raw := range map[string]string{
		"aaa line":      ok + "aaa new-model\n",
		"tacacs line":   ok + "tacacs server port49-1\n",
		"old tacacs":    ok + "tacacs-server host 172.100.100.1\n",
		"no hostname":   "username breakglass privilege 15\n",
		"empty answer":  "",
		"aaa in a line": ok + " login authentication aaa-list\n",
	} {
		good, why := l98EmptyConfig(raw)
		// An indented line that merely holds the word is not an AAA line.
		if name == "aaa in a line" {
			if !good {
				t.Errorf("%s: %s", name, why)
			}
			continue
		}
		if good {
			t.Errorf("%s was taken for an empty router", name)
		}
	}
}

func TestL98TopologiesUseTheEmptyStartupConfigs(t *testing.T) {
	for topo, cfg := range map[string]string{
		"l98-iosxe.clab.yml":     "l98-iosxe-startup.cfg",
		"l98-iosxe1718.clab.yml": "l98-iosxe-startup.cfg",
		"l98-eos.clab.yml":       "l98-eos-startup.cfg",
	} {
		raw, err := os.ReadFile(filepath.Join("topologies", topo))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "startup-config: ../configs/"+cfg) {
			t.Errorf("%s does not use %s", topo, cfg)
		}
	}
	// The images are the older rows' own: a change there is a change here.
	for topo, row := range map[string]string{"l98-iosxe.clab.yml": "iosxe.clab.yml", "l98-iosxe1718.clab.yml": "iosxe1718.clab.yml", "l98-eos.clab.yml": "eos.clab.yml"} {
		a, _ := os.ReadFile(filepath.Join("topologies", topo))
		b, _ := os.ReadFile(filepath.Join("topologies", row))
		img := regexp.MustCompile(`image: (\S+)`)
		x, y := img.FindSubmatch(a), img.FindSubmatch(b)
		if x == nil || y == nil || string(x[1]) != string(y[1]) {
			t.Errorf("%s names image %q, %s names %q", topo, x, row, y)
		}
	}
}
