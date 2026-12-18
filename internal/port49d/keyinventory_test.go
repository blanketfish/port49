package port49d

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/edkey"
	"github.com/blanketfish/port49/internal/keyfile"
)

func TestKeyInventoryWritesAPairOnceAndNamesIt(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { // LoadEd25519 reads under the secret-file rule, which refuses a group-writable directory
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := keyCmd([]string{"inventory", "--dir", dir}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	fi, err := os.Stat(filepath.Join(dir, "signing.key"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("signing.key: %v %v", fi, err)
	}
	priv, err := keyfile.LoadEd25519(filepath.Join(dir, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "signing.pub")); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("signing.pub: %v %v", fi, err)
	}
	pubPEM, err := os.ReadFile(filepath.Join(dir, "signing.pub"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := edkey.ParseEd25519Public(pubPEM, "signing.pub")
	if err != nil || !pub.Equal(priv.Public()) {
		t.Fatalf("signing.pub: %v", err)
	}
	if !strings.Contains(out.String(), edkey.Ed25519KeyID(pub)) {
		t.Fatalf("the key id is not printed: %s", out.String())
	}
	// Neither output carries the private key (the message is not printed:
	// it would be the key).
	if strings.Contains(out.String()+errOut.String(), "PRIVATE") {
		t.Fatal("key inventory printed a PRIVATE KEY block")
	}
	// Never over an existing key: that would strand every port49d verifying
	// against the old public half.
	out.Reset()
	errOut.Reset()
	if code := keyCmd([]string{"inventory", "--dir", dir}, &out, &errOut); code != 1 ||
		!strings.Contains(errOut.String(), "already exists") {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	// One file present, either one: refused before either is written, so no
	// lone new half is left beside an old one (conflict scan F14).
	for present, absent := range map[string]string{"signing.pub": "signing.key", "signing.key": "signing.pub"} {
		lone := t.TempDir()
		if err := os.WriteFile(filepath.Join(lone, present), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errOut.Reset()
		if code := keyCmd([]string{"inventory", "--dir", lone}, &out, &errOut); code != 1 ||
			!strings.Contains(errOut.String(), "already exists") {
			t.Fatalf("%s present: exit %d: %s", present, code, errOut.String())
		}
		if _, err := os.Stat(filepath.Join(lone, absent)); err == nil {
			t.Fatalf("%s present: a lone %s was written", present, absent)
		}
	}
}

// A directory that cannot be synced is a failure, and the pair is removed:
// no key is reported, or left, that a crash could lose.
func TestKeyInventoryRemovesThePairWhenTheDirectoryWontSync(t *testing.T) {
	old := inventoryKeySyncDir
	inventoryKeySyncDir = func(string) error { return errors.New("injected sync failure") }
	t.Cleanup(func() { inventoryKeySyncDir = old })
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	if code := keyCmd([]string{"inventory", "--dir", dir}, &out, &errOut); code != 1 ||
		!strings.Contains(errOut.String(), "injected sync failure") || out.Len() != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	for _, name := range []string{"signing.key", "signing.pub"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("%s was left", name)
		}
	}
}

// --dir is required: without it the command is usage, exit 2.
func TestKeyInventoryNeedsADirectory(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := keyCmd([]string{"inventory"}, &out, &errOut); code != 2 ||
		!strings.Contains(errOut.String(), "port49d key inventory: it needs --dir") || out.Len() != 0 {
		t.Fatalf("exit %d, out %q, err %q", code, out.String(), errOut.String())
	}
}
