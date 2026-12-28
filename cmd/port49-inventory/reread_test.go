package main

import (
	"os"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/inventory"
)

// The file that a dry run reads is the same as the start's until someone edits a source or a limit, and a file that does not load says why.
func TestADryRunRereadsTheConfigAndFindsWhatWasEdited(t *testing.T) {
	f := newFixture(t, 0o600)
	cfg, err := inventory.Load(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	reread := rereadOf(f.cfg, cfg)
	if rr, err := reread(); err != nil || !rr.Same {
		t.Fatalf("unchanged: %+v %v", rr, err)
	}
	raw, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "max_removed_percent") {
		raw = []byte(strings.Replace(string(raw), "\nsafety:", "\nsafety:\n  max_removed_percent: 25", 1))
		if !strings.Contains(string(raw), "max_removed_percent: 25") {
			raw = append(raw, []byte("\nsafety:\n  max_removed_percent: 25\n")...)
		}
	}
	if err := os.WriteFile(f.cfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if rr, err := reread(); err != nil || rr.Same || rr.MaxRemovedPercent != 25 || len(rr.Sources) != len(cfg.Sync) {
		t.Fatalf("edited: %+v %v", rr, err)
	}
	if err := os.WriteFile(f.cfg, []byte("sync: [{name: a, type: nonsense}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reread(); err == nil {
		t.Fatal("a file that does not load was read")
	}
}
