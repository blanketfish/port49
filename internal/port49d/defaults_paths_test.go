package port49d

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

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

// On a host with none of the package's files, check-config of a shipped-style config says every missing default in one run, and
// the paths in use as well, so that a first install needs one pass and not one per file.
func TestCheckConfigOnAnEmptyHostSaysEveryMissingDefaultAtOnce(t *testing.T) {
	root := safeDir(t)
	l := config.FileLayout{Etc: filepath.Join(root, "etc"), BrokerState: filepath.Join(root, "bs"), InventoryEtc: filepath.Join(root, "ie"),
		InventoryState: filepath.Join(root, "is"), Spool: filepath.Join(root, "sp"), Share: filepath.Join(root, "sh")}
	defer config.UseLayout(l)()
	key := filepath.Join(root, "enc.key")
	os.WriteFile(key, make([]byte, 32), 0o400)
	cfg := filepath.Join(root, "port49d.yaml")
	os.WriteFile(cfg, []byte("encryption: {current: {id: e1, secret_ref: \"file:"+key+"\"}}\n"+
		"stores: {directory: {etcd: {endpoints: [https://etcd-0:2379]}}}\n"), 0o600)
	var out bytes.Buffer
	n := checkConfig(cfg, config.RoleDaemon, &out)
	for _, want := range []string{l.EtcdCA(), l.EtcdCert("port49d"), l.EtcdKey("port49d"), l.InventoryFile(), l.PolicyFile()} {
		if got := strings.Count(out.String(), "the default "+want+" is used"); got != 1 {
			t.Errorf("%s is said %d times, want once:\n%s", want, got, out.String())
		}
		if !strings.Contains(out.String(), "path ") || !strings.Contains(out.String(), want+" (default)") {
			t.Errorf("%s is not in the path lines:\n%s", want, out.String())
		}
	}
	if n < 5 {
		t.Errorf("%d refusals, want one for each of the five files", n)
	}
}

// The broker's start stops on a default file that is not there too, naming the path, the default and the setting.
func TestTheBrokersStartStopsOnAMissingDefaultFile(t *testing.T) {
	f := splitFleet(t)
	l := config.Layout
	l.Etc = filepath.Join(safeDir(t), "no-etc")
	defer config.UseLayout(l)()
	withoutLine(t, f.broker, "inventory_file:")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err := runBroker(ctx, f.broker)
	want := "inventory_file is not set, so the default " + filepath.Join(l.Etc, "inventory.yaml") + " is used"
	if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "or set inventory_file to the one you use") {
		t.Fatalf("the broker's start: %v", err)
	}
}
