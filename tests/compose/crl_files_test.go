package compose

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runCrls runs setup.sh's crls() on two directories, with a pub() that needs no root.
func runCrls(t *testing.T, src, dst string) (string, error) {
	t.Helper()
	script := "set -eu\npub() { install -m 0644 \"$1\" \"$2\"; }\n" + setupFunc(t, "crls") + `crls "$1" "$2"` + "\n"
	out, err := exec.Command("sh", "-c", script, "sh", src, dst).CombinedOutput()
	return string(out), err
}

// A revocation list kept as a file reaches the broker's folder: the client-certificates page tells people to
// put local/broker/<name>.crl there and to name /etc/port49/broker/<name>.crl.
func TestSetupCopiesTheCRLFilesBesideTheClientCA(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	for name, body := range map[string]string{"corp_ca.crl": "list", "other.crl": "list2", "client-ca.pem": "ca"} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := runCrls(t, src, dst); err != nil {
		t.Fatalf("crls: %v\n%s", err, out)
	}
	for name, want := range map[string]string{"corp_ca.crl": "list", "other.crl": "list2"} {
		got, err := os.ReadFile(filepath.Join(dst, name))
		if err != nil || string(got) != want {
			t.Errorf("%s in the broker's folder: %q, %v; want %q", name, got, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(dst, "client-ca.pem")); err == nil {
		t.Error("crls() copied a file that is not a list")
	}
}

// With no list, setup goes on and copies nothing: most installs have none.
func TestSetupWithNoCRLFilesCopiesNothing(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	if out, err := runCrls(t, src, dst); err != nil {
		t.Fatalf("crls with no list: %v\n%s", err, out)
	}
	if left, _ := os.ReadDir(dst); len(left) != 0 {
		t.Fatalf("copied %d files from nothing", len(left))
	}
}

// setup.sh calls crls() for the broker's volume, and the README names the path.
func TestSetupCallsCRLsForTheBrokerVolume(t *testing.T) {
	b, err := os.ReadFile("../../deploy/compose/setup.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `crls "$L/broker" /vol/broker-etc/broker`) {
		t.Fatal("setup.sh never calls crls() for /vol/broker-etc/broker")
	}
}
