package ci

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// A stop of port49d, the broker or the inventory service goes on writing the logs while their reader moves, for up to 55
// s after the signal, and compose kills a container at 10 s unless told otherwise.
func TestComposeServicesGetTimeToWriteTheirLogsAtAStop(t *testing.T) {
	for file, want := range map[string][]string{
		"compose.yaml":           {"port49-broker", "port49d"},
		"compose.inventory.yaml": {"port49-inventory"},
	} {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "compose", file))
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			Services map[string]struct {
				Grace string `yaml:"stop_grace_period"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		for _, name := range want {
			d, err := time.ParseDuration(c.Services[name].Grace)
			if err != nil || d < 60*time.Second {
				t.Errorf("%s: service %s has stop_grace_period %q; it needs 60s or more, or a stop that is still writing its log is killed at 10 s and loses records", file, name, c.Services[name].Grace)
			}
		}
	}
}
