package ci

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// check-config: the reference section is its one home; the policy and inventory pages carry their fixes.
func init() {
	mustSay["reference/config/port49d.md"] = append(mustSay["reference/config/port49d.md"],
		"port49d check-config", "port49-broker check-config", "not checked", "0 refusals",
	)
	mustSay["agents/reference/config/port49d.md"] = append(mustSay["agents/reference/config/port49d.md"],
		"port49d check-config", "port49-broker check-config", "--as-root", "not checked", "a start would fail",
		"0 refusals", "do not match", "33 or 34 bytes", "newline", "`notice:`", "scrape",
	)
	mustSay["operate/policy/roles-scopes-grants.md"] = append(mustSay["operate/policy/roles-scopes-grants.md"], "port49d check-config")
}

// snippetOf is the text of a README between its --8<-- start and end markers for name.
func snippetOf(t *testing.T, file, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(file)))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	start := strings.Index(s, "[start:"+name+"]")
	end := strings.Index(s, "[end:"+name+"]")
	if start < 0 || end < start {
		t.Fatalf("%s has no %s snippet", file, name)
	}
	return s[start:end]
}

func TestTheInstallAndUpgradeStepsRunCheckConfig(t *testing.T) {
	for _, name := range []string{"install", "upgrade"} {
		s := snippetOf(t, "deploy/systemd/README.md", name)
		for _, want := range []string{"sudo -u port49d port49d check-config", "sudo -u port49-broker port49-broker check-config"} {
			if !strings.Contains(s, want) {
				t.Errorf("deploy/systemd/README.md %s snippet does not run %q", name, want)
			}
		}
	}
	if s := snippetOf(t, "deploy/compose/README.md", "upgrade"); !strings.Contains(s, "check-config") {
		t.Error("deploy/compose/README.md upgrade snippet does not run check-config")
	}
}
