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
	for _, path := range []string{filepath.Join(t.TempDir(), "gone", "acct.jsonl"), readOnlyDirSpool(t)} {
		_, nerr := NewSpool(1, path, nopSink{}, testMetrics())
		cerr := CheckSpool(path)
		if nerr == nil || fmt.Sprint(nerr) != fmt.Sprint(cerr) {
			t.Errorf("%s: NewSpool %v, CheckSpool %v", path, nerr, cerr)
		}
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
