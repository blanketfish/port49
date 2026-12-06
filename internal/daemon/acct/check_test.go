package acct

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/decision"
)

type nopSink struct{}

func (nopSink) Emit(decision.Record)        {}
func (nopSink) Write(decision.Record) error { return nil }

func testMetrics() *metrics.Metrics { return metrics.New(prometheus.NewRegistry()) }

// readOnlyDirSpool is a spool path in a 0500 directory; root writes anyway, so it skips.
func readOnlyDirSpool(t *testing.T) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root writes into any directory")
	}
	dir := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	return filepath.Join(dir, "acct.jsonl")
}

// A missing directory, and one we cannot write, give probeWritable's line; nothing is created.
func TestCheckSpoolSaysWhatNewSpoolSaysAndCreatesNothing(t *testing.T) {
	asDir := filepath.Join(t.TempDir(), "acct.jsonl")
	if err := os.Mkdir(asDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(t.TempDir(), "acct.jsonl")
	if err := os.Symlink(filepath.Join(filepath.Dir(dangling), "target.jsonl"), dangling); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		path    string
		refused bool
	}{
		"missing directory": {filepath.Join(t.TempDir(), "gone", "acct.jsonl"), true},
		"read-only dir":     {readOnlyDirSpool(t), true},
		"a directory":       {asDir, true},
		"a dangling link":   {dangling, false},
	} {
		_, nerr := NewSpool(1, c.path, nopSink{}, testMetrics())
		cerr := CheckSpool(c.path)
		if (nerr != nil) != c.refused || fmt.Sprint(nerr) != fmt.Sprint(cerr) {
			t.Errorf("%s: NewSpool %v, CheckSpool %v", name, nerr, cerr)
		}
	}
	if _, err := os.Lstat(asDir + ".draining"); err == nil {
		t.Error("a directory spool made a draining file")
	}
	ok := filepath.Join(t.TempDir(), "acct.jsonl")
	if err := CheckSpool(ok); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(ok); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("CheckSpool created %s", ok)
	}
}

// An existing spool file we cannot write is refused as NewSpool refuses it.
func TestCheckSpoolRefusesAnExistingFileWeCannotWrite(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes any file")
	}
	path := filepath.Join(t.TempDir(), "acct.jsonl")
	if err := os.WriteFile(path, nil, 0o400); err != nil {
		t.Fatal(err)
	}
	_, nerr := NewSpool(1, path, nopSink{}, testMetrics())
	cerr := CheckSpool(path)
	if nerr == nil || fmt.Sprint(nerr) != fmt.Sprint(cerr) {
		t.Fatalf("NewSpool %v, CheckSpool %v", nerr, cerr)
	}
}
