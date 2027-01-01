package ci

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The containers of port49 rotate their logs: the broker writes a line for each
// refused request, and Docker's default keeps every line until the container is
// removed. etcd has none of this entry: a change to its configuration would make
// all three members again at once at an update.
func TestComposeServicesRotateTheirLogs(t *testing.T) {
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
				Restart string `yaml:"restart"`
				Logging *struct {
					Driver  string            `yaml:"driver"`
					Options map[string]string `yaml:"options"`
				} `yaml:"logging"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		for _, name := range want {
			s, ok := c.Services[name]
			if !ok {
				t.Errorf("%s: no service %s", file, name)
				continue
			}
			if s.Logging == nil || s.Logging.Driver != "json-file" {
				t.Errorf("%s: %s has no json-file logging", file, name)
				continue
			}
			size := s.Logging.Options["max-size"]
			n, err := strconv.Atoi(s.Logging.Options["max-file"])
			if !strings.HasSuffix(size, "m") || err != nil || n < 2 {
				t.Errorf("%s: %s: max-size %q, max-file %q: set both, with at least two files", file, name, size,
					s.Logging.Options["max-file"])
			}
		}
		for name, s := range c.Services {
			etcd := strings.HasPrefix(name, "etcd-")
			if s.Restart != "" && s.Logging == nil && !etcd {
				t.Errorf("%s: %s restarts but does not rotate its log", file, name)
			}
			if etcd && s.Logging != nil {
				t.Errorf("%s: %s has a logging entry: an update would make all etcd members again at once", file, name)
			}
		}
	}
}
