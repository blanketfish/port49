//go:build compose

package compose

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A device key as `port49d key device` writes it: 32 hex characters and a newline.
var deviceKeyShape = regexp.MustCompile(`^[0-9a-f]{32}\n$`)

// TestComposeSavesANewDeviceKey runs the two commands of the key rotation page's Containers tab as they
// are written there (docs/site/operate/keys/device-key.md, "Make the new key"): the one that makes tacacs_v2 in
// the port49d-keys volume, and the one that saves a copy of it in local/. It then checks what the page
// says about the copy: a tar archive of the one file, mode 0600, the same bytes as the file in the volume,
// and nothing of the key on the terminal.
//
// The key is made here, by the page's own command. No failure message carries it or the archive.
func TestComposeSavesANewDeviceKey(t *testing.T) {
	makeKey, saveKey := newDeviceKeyCommands(t)
	s := newStack(t)
	s.run("build")
	s.run("up", "-d")
	s.ready("127.0.0.1:9049")

	// The page's volume name is for the project `port49`, and it says that `-p` changes the prefix.
	const pageVolume = "port49_port49d-keys"
	if !strings.Contains(makeKey, " "+pageVolume+":") {
		t.Fatalf("the page's command no longer names the volume %s: update this test", pageVolume)
	}
	makeKey = strings.Replace(makeKey, pageVolume, project+"_port49d-keys", 1)

	// The directory the page says to stand in, deploy/compose, with the stack's own local/ in it. The
	// environment names this test's project and files, as an operator's directory and `-p` would.
	dir := t.TempDir()
	if err := os.Symlink(s.local, filepath.Join(dir, "local")); err != nil {
		t.Fatal(err)
	}
	sh := func(script string) (stdout, stderr []byte, err error) {
		cmd := exec.Command("sh", "-c", script)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "COMPOSE_PROJECT_NAME="+project, "COMPOSE_FILE="+s.file,
			"PORT49_COMPOSE_LOCAL="+s.local, "PORT49_COMPOSE_CONFIG="+s.config)
		var o, e bytes.Buffer
		cmd.Stdout, cmd.Stderr = &o, &e
		err = cmd.Run()
		return o.Bytes(), e.Bytes(), err
	}

	madeOut, madeErr, err := sh(makeKey)
	if err != nil {
		t.Fatalf("the page's command that makes the key failed: %v (its output is not shown: %d and %d bytes)",
			err, len(madeOut), len(madeErr))
	}
	// The process's umask must not be what makes the copy private: the command sets its own.
	savedOut, savedErr, err := sh("umask 022; " + saveKey)
	if err != nil {
		t.Fatalf("the page's command that saves the key failed: %v (its output is not shown: %d and %d bytes)",
			err, len(savedOut), len(savedErr))
	}

	saved := filepath.Join(dir, savedDeviceKey)
	info, err := os.Lstat(saved)
	if err != nil {
		t.Fatalf("the copy is not at %s: %v", savedDeviceKey, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Errorf("%s is %v, want a regular file of mode 0600", savedDeviceKey, info.Mode())
	}
	archive, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}

	// One entry, the key file, as it is in the volume: root, gid 65532, 0440.
	tr := tar.NewReader(bytes.NewReader(archive))
	hdr, err := tr.Next()
	if err != nil {
		t.Fatalf("%s is not a tar archive with an entry: %v", savedDeviceKey, err)
	}
	key, err := io.ReadAll(tr)
	if err != nil {
		t.Fatalf("reading the entry %s: %v", hdr.Name, err)
	}
	if hdr.Name != "tacacs_v2" || hdr.Typeflag != tar.TypeReg {
		t.Errorf("the archive's entry is %q (type %q), want the regular file tacacs_v2", hdr.Name, hdr.Typeflag)
	}
	if hdr.Uid != 0 || hdr.Gid != 65532 || hdr.Mode&0o777 != 0o440 {
		t.Errorf("the archived file is %d:%d mode %#o, want 0:65532 mode 0440 as the page says",
			hdr.Uid, hdr.Gid, hdr.Mode&0o777)
	}
	if next, err := tr.Next(); !errors.Is(err, io.EOF) {
		name := ""
		if next != nil {
			name = next.Name
		}
		t.Errorf("the archive holds more than the one file: a second entry %q (%v)", name, err)
	}
	if !deviceKeyShape.Match(key) {
		t.Fatalf("the archived file is %d bytes and not 32 hex characters and a newline", len(key))
	}

	// The same bytes as the file port49d reads, compared by hash.
	out, err := exec.Command("docker", "run", "--rm", "-v", project+"_port49d-keys:/k:ro", "--entrypoint", "sha256sum",
		"port49-setup:dev", "/k/tacacs_v2").Output()
	if err != nil {
		t.Fatalf("hashing the key in the volume: %v", err)
	}
	sum := sha256.Sum256(key)
	if fields := strings.Fields(string(out)); len(fields) == 0 || fields[0] != hex.EncodeToString(sum[:]) {
		t.Error("the archived file is not the file in the port49d-keys volume: the hashes differ")
	}

	// Nothing of the key on the terminal, from either command. The redirect takes the archive, so the
	// saving command's standard output is empty.
	secret := bytes.TrimSpace(key)
	for name, b := range map[string][]byte{
		"the making command's standard output": madeOut, "the making command's standard error": madeErr,
		"the saving command's standard output": savedOut, "the saving command's standard error": savedErr,
	} {
		if bytes.Contains(b, secret) {
			t.Errorf("%s carries the key", name)
		}
	}
	if len(savedOut) != 0 {
		t.Errorf("the saving command wrote %d bytes to the terminal's standard output, want none", len(savedOut))
	}
	// The rest of the page, on this stack: steps 2 to 6.
	deviceKeyStepsOnTheStack(t, s, key)
}
