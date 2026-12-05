package config

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/secretref"
)

// configWithFileKey is the standing config with an encryption.current that is a file: reference to a
// 0600 file holding body.
func configWithFileKey(t *testing.T, body string) string {
	t.Helper()
	setSecrets(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // the secret-file rule refuses a group-writable directory
		t.Fatal(err)
	}
	key := filepath.Join(dir, "enc.key")
	if body != "\x00missing" {
		if err := os.WriteFile(key, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	invPath := write(t, "inventory.yaml", inv)
	return write(t, "port49d.yaml", fmt.Sprintf(sampleNoEncryption, invPath)+
		"\nencryption: {current: {id: v1, secret_ref: \"file:"+key+"\"}}\n")
}

// LoadWith on a checking resolver refuses what Load refuses, in Load's words, for a missing encryption
// key file and a 16-byte one; passes 32, 33 and 34 bytes; and a 33-byte key with no newline passes
// the check and fails Load (Review Focus 1).
func TestLoadWithACheckingResolverHoldsTheKeySizeRule(t *testing.T) {
	for _, c := range []struct {
		body      string
		loadFails bool
		checkOK   bool
	}{
		{"\x00missing", true, false},
		{"", true, false},
		{strings.Repeat("a", 16), true, false},
		{strings.Repeat("a", 32), false, true},
		{strings.Repeat("a", 32) + "\n", false, true},
		{strings.Repeat("a", 32) + "\r\n", false, true},
		{strings.Repeat("a", 33), true, true}, // the known gap
		{strings.Repeat("a", 35), true, false},
	} {
		path := configWithFileKey(t, c.body)
		_, lerr := Load(path)
		_, cerr := LoadWith(path, RoleDaemon, secretref.NewChecking())
		if (lerr != nil) != c.loadFails || (cerr == nil) != c.checkOK {
			t.Errorf("%d bytes: Load %v, check %v", len(c.body), lerr, cerr)
		}
		if lerr != nil && cerr != nil && lerr.Error() != cerr.Error() {
			t.Errorf("%d bytes: Load says %q, the check %q", len(c.body), lerr, cerr)
		}
	}
}

// An env: encryption key is not looked up: Load refuses it unset, LoadWith passes and records it.
func TestLoadWithACheckingResolverRecordsAnEnvKey(t *testing.T) {
	setSecrets(t)
	invPath := write(t, "inventory.yaml", inv)
	path := write(t, "port49d.yaml", fmt.Sprintf(sampleNoEncryption, invPath)+
		"\nencryption: {current: {id: v1, secret_ref: env:T_ENC_UNSET}}\n")
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted an unset key")
	}
	cfg, err := LoadWith(path, RoleDaemon, secretref.NewChecking())
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.Secrets.Unchecked()
	for _, at := range []string{`encryption.current.secret_ref (id "v1")`, "keys.prod_key version 3 secret_ref"} {
		if !slices.Contains(got, at) {
			t.Errorf("Unchecked %q lacks %q", got, at)
		}
	}
}

// A Config loaded by a checking resolver holds no secret: Keyring panics rather than return empty keys,
// and EncryptionKeys refuses. A Config built by hand, with no resolver, still gives a Keyring.
func TestAFailsLoudlyOnACheckingConfigsKeys(t *testing.T) {
	path := configWithFileKey(t, strings.Repeat("a", 32))
	cfg, err := LoadWith(path, RoleDaemon, secretref.NewChecking())
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("Keyring returned on a checking Config")
			}
		}()
		cfg.Keyring()
	}()
	if _, err := cfg.EncryptionKeys(); err == nil {
		t.Error("EncryptionKeys returned keys on a checking Config")
	}
	_ = Config{}.Keyring() // no resolver: not a checking Config
}

// A Config from Load holds a resolving resolver: CheckSecret refuses on it, it does not panic or record.
func TestConfigCheckSecretOnAResolvingResolverRefuses(t *testing.T) {
	c := Config{Secrets: secretref.New()}
	for _, text := range []string{"file:/x", "env:SOMETHING"} {
		if err := c.CheckSecret("at", text); err == nil {
			t.Errorf("%s: accepted", text)
		}
	}
	if got := c.Secrets.Unchecked(); len(got) != 0 {
		t.Fatalf("a resolving resolver recorded %q", got)
	}
}

// CheckSecret hands a reference to the checking resolver, and a Config built by hand gets one.
func TestConfigCheckSecret(t *testing.T) {
	var c Config
	if err := c.CheckSecret("at", "env:SOMETHING"); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckSecret("at", "file:/nonexistent-dir/x"); err == nil || !strings.HasPrefix(err.Error(), "at ") {
		t.Fatal(err)
	}
}
