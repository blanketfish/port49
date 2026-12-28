package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/testpki"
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

// An edited policy_file or sync_timeout is read as it is now, and a dry run uses the new ones: the policy decides the keys, and the timeout
// how long a source may take.
func TestADryRunRereadsThePolicyFileAndTheSyncTimeout(t *testing.T) {
	f := newFixture(t, 0o600)
	cfg, err := inventory.Load(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	reread := rereadOf(f.cfg, cfg)
	raw, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(filepath.Dir(f.cfg), "policy-new.yaml")
	edited := strings.Replace(string(raw), "policy_file: "+cfg.PolicyFile, "policy_file: "+other+"\nsync_timeout: 45s", 1)
	if edited == string(raw) {
		t.Fatal("the fixture has no policy_file line to edit")
	}
	if err := os.WriteFile(f.cfg, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	rr, err := reread()
	if err != nil || rr.Same || rr.PolicyFile != other || rr.Timeout != 45*time.Second {
		t.Fatalf("an edited policy_file and sync_timeout: %+v %v", rr, err)
	}
	// each alone is an edit
	for name, change := range map[string]string{"policy_file": "policy_file: " + other, "sync_timeout": "sync_timeout: 45s"} {
		only := strings.Replace(string(raw), "policy_file: "+cfg.PolicyFile, "policy_file: "+cfg.PolicyFile+"\n"+change, 1)
		if name == "policy_file" {
			only = strings.Replace(string(raw), "policy_file: "+cfg.PolicyFile, change, 1)
		}
		if err := os.WriteFile(f.cfg, []byte(only), 0o600); err != nil {
			t.Fatal(err)
		}
		if rr, err := reread(); err != nil || rr.Same {
			t.Errorf("%s alone is not seen as an edit: %+v %v", name, rr, err)
		}
	}
}

// A secret that the file names is part of what a dry run compares, and the filter lines come from the edited file.
func TestADryRunSeesAReplacedTokenAndTheEditedFilterLines(t *testing.T) {
	f := newFixture(t, 0o600)
	token := filepath.Join(f.dir, "token")
	if err := os.WriteFile(token, []byte("0123456789abcdef0123456789abcdef01234567"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(bytes.TrimSuffix(bytes.TrimSpace(raw), []byte("]")), []byte(", {name: nb, type: netbox, url: \"https://netbox.test\", ca_file: "+
		filepath.Join(f.pki, testpki.InvCA)+", token_secret_ref: \"file:"+token+"\"}]\n")...)
	if err := os.WriteFile(f.cfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := inventory.Load(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	reread := rereadOf(f.cfg, cfg)
	if rr, err := reread(); err != nil || !rr.Same {
		t.Fatalf("unchanged: %+v %v", rr, err)
	}
	if err := os.WriteFile(token, []byte("fedcba9876543210fedcba9876543210fedcba98"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rr, err := reread(); err != nil || rr.Same {
		t.Fatalf("a replaced token is not an edit: %+v %v", rr, err)
	}
	edited := strings.Replace(string(raw), "token_secret_ref:", "filter: {tags: [lab]}, token_secret_ref:", 1)
	if err := os.WriteFile(f.cfg, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	rr, err := reread()
	if err != nil || rr.Same || !strings.Contains(strings.Join(rr.FilterLines, "|"), `"lab"`) {
		t.Fatalf("the edited tag is not in the filter lines: %+v %v", rr.FilterLines, err)
	}
}
