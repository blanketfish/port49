//go:build linux

package port49d

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
)

func TestBaselinePathIsBesideTheSpoolOrInTheStateDir(t *testing.T) {
	d := config.Config{}
	d.Accounting.SpoolPath = "/var/spool/port49d/acct.jsonl"
	if got, want := baselinePath(d), "/var/spool/port49d/acct.jsonl.baseline.json"; got != want {
		t.Errorf("port49d: %s, want %s", got, want)
	}
	b := config.Config{Role: config.RoleBroker, Broker: &config.BrokerConfig{StateDir: "/var/lib/port49-broker"}}
	if got, want := baselinePath(b), "/var/lib/port49-broker/baseline.json"; got != want {
		t.Errorf("port49-broker: %s, want %s", got, want)
	}
}

func sampleBaseline() bundle.Baseline {
	return bundle.Baseline{Version: bundle.BaselineVersion, Bundle: "b-1", Assessed: true,
		Devices: []bundle.BaselineDevice{{Name: "leaf1", Platform: "arista_eos", Transport: "tcp", KeyRef: "prod",
			Quarantine: []bundle.QuarantineSpan{{From: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Lapsing: true}}}},
		Scopes: []bundle.BaselineScope{{Name: "all", SecurityLog: true, Selects: []string{"leaf1"}}}}
}

func TestABaselineRoundTrips(t *testing.T) {
	cfg := config.Config{}
	path := filepath.Join(safeDir(t), "acct.jsonl.baseline.json")
	want := sampleBaseline()
	if err := writeBaseline(cfg, path, want); err != nil {
		t.Fatal(err)
	}
	got, ok, err := readBaseline(path)
	if err != nil || !ok {
		t.Fatalf("read: ok=%v err=%v", ok, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v, %v", fi, err)
	}
}

func TestReadBaselinePassesOverWhatItCannotUse(t *testing.T) {
	dir := safeDir(t)
	put := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(put("target.json", `{"version":1,"bundle":"b"}`, 0o600), link); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := readBaseline(link); ok || err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("a symlink: ok=%v err=%v, want it said to be no regular file", ok, err)
	}
	defer func(n int64) { maxBaselineBytes = n }(maxBaselineBytes)
	maxBaselineBytes = 64
	big := put("big.json", `{"version":1,"bundle":"b","devices":[{"name":"a"}],"scopes":[]}`+strings.Repeat(" ", 64), 0o600)
	if _, ok, err := readBaseline(big); ok || err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a file over the cap: ok=%v err=%v", ok, err)
	}
	maxBaselineBytes = 64 << 20
	missing := filepath.Join(dir, "none.json")
	if _, ok, err := readBaseline(missing); ok || err != nil {
		t.Fatalf("a missing file is no baseline and no fault: ok=%v err=%v", ok, err)
	}
	for name, path := range map[string]string{
		"truncated":        put("trunc.json", `{"version":1,`, 0o600),
		"wrong version":    put("v2.json", `{"version":2,"bundle":"b"}`, 0o600),
		"writable by all":  put("open.json", `{"version":1,"bundle":"b"}`, 0o666),
		"hollow":           put("hollow.json", `{"version":1,"bundle":"b"}`, 0o600),
		"no devices":       put("nodev.json", `{"version":1,"bundle":"b","devices":[],"scopes":[]}`, 0o600),
		"unsorted selects": put("unsorted.json", `{"version":1,"bundle":"b","devices":[{"name":"a"}],"scopes":[{"name":"s","selects":["b","a"]}]}`, 0o600),
		"no bundle":        put("nobundle.json", `{"version":1,"devices":[{"name":"a"}],"scopes":[]}`, 0o600),
		"no scopes":        put("noscopes.json", `{"version":1,"bundle":"b","devices":[{"name":"a"}]}`, 0o600),
	} {
		_, ok, err := readBaseline(path)
		if ok || err == nil {
			t.Errorf("%s: ok=%v err=%v, want a fault", name, ok, err)
			continue
		}
		if !strings.Contains(err.Error(), path) {
			t.Errorf("%s: %q does not name %s", name, err, path)
		}
	}
}
