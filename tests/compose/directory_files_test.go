package compose

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The directory's files reach the broker's folder as "Connect the directory" says: the CA and krb5.conf readable, and
// everything else, a keytab or a bind password, for the broker alone.
func TestSetupCopiesTheDirectoryFilesWithTheirModes(t *testing.T) {
	src, dst := t.TempDir(), filepath.Join(t.TempDir(), "directory")
	want := map[string]os.FileMode{"ca.pem": 0o644, "krb5.conf": 0o644, "svc-port49.keytab": 0o600, "bind": 0o600}
	for name := range want {
		if err := os.WriteFile(filepath.Join(src, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := "set -eu\ndir() { mkdir -p \"$1\"; }\npub() { install -m 0644 \"$1\" \"$2\"; }\nkey() { install -m 0600 \"$1\" \"$2\"; }\n" +
		setupFunc(t, "directory") + `directory "$1" "$2"` + "\n"
	run := func(src, dst string) {
		t.Helper()
		if out, err := exec.Command("sh", "-c", script, "sh", src, dst).CombinedOutput(); err != nil {
			t.Fatalf("directory: %v\n%s", err, out)
		}
	}
	run(src, dst)
	for name, mode := range want {
		fi, err := os.Stat(filepath.Join(dst, name))
		if err != nil {
			t.Error(err)
			continue
		}
		if fi.Mode().Perm() != mode {
			t.Errorf("%s has mode %04o in the broker's folder, want %04o", name, fi.Mode().Perm(), mode)
		}
	}
	// Most installs have no directory: nothing is made, and setup goes on.
	none := filepath.Join(t.TempDir(), "directory")
	run(filepath.Join(src, "missing"), none)
	if _, err := os.Stat(none); err == nil {
		t.Error("a folder was made for an install with no directory")
	}
}
