package port49d

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/config"
)

// withoutLine drops the config line that starts with prefix.
func withoutLine(t *testing.T, cfgPath, prefix string) {
	t.Helper()
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	n := 0
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, prefix) {
			n++
			continue
		}
		kept = append(kept, l)
	}
	if n != 1 {
		t.Fatalf("%d lines start with %q", n, prefix)
	}
	if err := os.WriteFile(cfgPath, []byte(strings.Join(kept, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

// check-config prints every path in use and marks the ones the config left to a default.
func TestCheckConfigPrintsEveryPathAndMarksTheDefaults(t *testing.T) {
	cfgPath := writeRunConfig(t, brokerConfig(t, minimalPolicy).Broker)
	dir := filepath.Dir(cfgPath)
	l := config.Layout
	l.Spool = dir
	defer config.UseLayout(l)()
	withoutLine(t, cfgPath, "accounting:")
	var out bytes.Buffer
	if n := checkConfig(cfgPath, config.RoleDaemon, &out); n != 0 {
		t.Fatalf("%d refusals:\n%s", n, out.String())
	}
	for _, want := range []string{
		"port49d check-config: path accounting.spool_path: " + filepath.Join(dir, "acct.jsonl") + " (default)\n",
		"port49d check-config: path inventory_file: " + filepath.Join(dir, "inventory.yaml") + "\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if regexp.MustCompile(`inventory_file: \S+ \(default\)`).MatchString(out.String()) {
		t.Errorf("a written path is marked as a default:\n%s", out.String())
	}
}

// A default with nothing at it stops check-config and the start, and the refusal says which setting to write.
func TestAMissingDefaultFileStopsTheCheckAndTheStart(t *testing.T) {
	cfgPath := writeRunConfig(t, brokerConfig(t, minimalPolicy).Broker)
	dir := filepath.Dir(cfgPath)
	l := config.Layout
	l.Etc = filepath.Join(dir, "no-etc")
	defer config.UseLayout(l)()
	withoutLine(t, cfgPath, "inventory_file:")
	want := []string{"inventory_file is not set, so the default " + filepath.Join(l.Etc, "inventory.yaml") + " is used",
		"or set inventory_file to the one you use"}
	var out bytes.Buffer
	if n := checkConfig(cfgPath, config.RoleDaemon, &out); n == 0 {
		t.Fatalf("check-config passed:\n%s", out.String())
	}
	for _, w := range want {
		if !strings.Contains(out.String(), w) {
			t.Errorf("check-config lacks %q:\n%s", w, out.String())
		}
	}
	_, err := runExpectingRefusal(t, cfgPath)
	if err == nil {
		t.Fatal("port49d started on a default file that is not there")
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("the start's refusal lacks %q: %v", w, err)
		}
	}
}
