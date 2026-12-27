//go:build linux

package port49d

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/issuer"
	"github.com/blanketfish/port49/internal/oidc"
)

// caFiles is a new issuing CA as the files a Secret would hold.
func caFiles(t *testing.T) map[string][]byte {
	t.Helper()
	cert, key, err := issuer.New(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{issuer.CertFile: cert, issuer.KeyFile: key}
}

// secretGeneration writes one generation of a Secret volume as the kubelet does: files at 0440 in
// ..name, and ..data pointing at it.
func secretGeneration(t *testing.T, dir, name string, files map[string][]byte) {
	t.Helper()
	g := filepath.Join(dir, name)
	if err := os.Mkdir(g, 0o755); err != nil {
		t.Fatal(err)
	}
	for f, b := range files {
		if err := os.WriteFile(filepath.Join(g, f), b, 0o440); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(g, 0o755|fs.ModeSetgid|fs.ModeDir); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, "..data_tmp")
	if err := os.Symlink(name, tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
}

// secretVolume is a mounted Secret volume: the root mode 3777 on a read-only mount, each file a link
// through ..data to the current generation.
func secretVolume(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	secretGeneration(t, dir, "..gen_a", files)
	for f := range files {
		if err := os.Symlink(filepath.Join("..data", f), filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o777|fs.ModeSticky); err != nil {
		t.Fatal(err)
	}
	old := fence.ReadOnlyFS
	fence.ReadOnlyFS = func(*os.File) (bool, error) { return true, nil }
	t.Cleanup(func() { fence.ReadOnlyFS = old })
	return dir
}

func providedConfig(dir string) config.Config {
	return config.Config{Role: config.RoleBroker, Broker: &config.BrokerConfig{StateDir: "/var/lib/x", IssuingCADir: dir,
		Identity: &oidc.Config{Issuance: &oidc.Issuance{CertificateLifetime: time.Hour}}}}
}

// Files at 0440 behind two links load and issue. The same 0440 key in broker.state_dir is still refused.
func TestAProvidedIssuingCALoadsAndTheStateDirKeepsItsStrictRule(t *testing.T) {
	files := caFiles(t)
	dir := secretVolume(t, files)
	l := loadIssuer(providedConfig(dir), time.Now())
	if l.ca.Unavailable != nil {
		t.Fatalf("the mounted CA: %v\n%s", l.ca.Unavailable, strings.Join(l.lines, "\n"))
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.ca.Issue(pub, issuer.SignIn{Principal: "user:alice@example.com", Issuer: "https://idp.example.com",
		Subject: "sub", Sid: "sid"}, time.Now(), time.Hour); err != nil {
		t.Fatalf("issue: %v", err)
	}
	state := stateDir(t)
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(state, name), b, 0o440); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(state, name), 0o440); err != nil {
			t.Fatal(err)
		}
	}
	cfg := providedConfig("")
	cfg.Broker.StateDir = state
	if l := loadIssuer(cfg, time.Now()); l.ca.Unavailable == nil {
		t.Fatal("a 0440 key in broker.state_dir was accepted")
	}
}

// A key of mode 0444 and a link that points out of the folder are refused.
func TestAProvidedIssuingCAKeyThatIsReadableByAllOrLinkedFromOutsideIsRefused(t *testing.T) {
	files := caFiles(t)
	dir := secretVolume(t, files)
	if err := os.Chmod(filepath.Join(dir, "..gen_a", issuer.KeyFile), 0o444); err != nil {
		t.Fatal(err)
	}
	if l := loadIssuer(providedConfig(dir), time.Now()); l.ca.Unavailable == nil {
		t.Error("a 0444 key was accepted")
	}
	dir = secretVolume(t, map[string][]byte{issuer.CertFile: files[issuer.CertFile]})
	elsewhere := t.TempDir()
	if err := os.Chmod(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(elsewhere, "k"), files[issuer.KeyFile], 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(elsewhere, "k"), filepath.Join(dir, issuer.KeyFile)); err != nil {
		t.Fatal(err)
	}
	if l := loadIssuer(providedConfig(dir), time.Now()); l.ca.Unavailable == nil {
		t.Error("a key linked from outside the folder was accepted")
	}
}

// The kubelet replaces a Secret's files at once; the broker reads five files one by one. A change between
// two of its reads must not leave it with the old pair and no "next" file.
func TestTheCAIsReadFromOneMoment(t *testing.T) {
	old, next := caFiles(t), caFiles(t)
	dir := secretVolume(t, map[string][]byte{
		issuer.CertFile: old[issuer.CertFile], issuer.KeyFile: old[issuer.KeyFile],
		issuer.NextCertFile: next[issuer.CertFile], issuer.NextKeyFile: next[issuer.KeyFile]})
	fired := false
	was := afterIssuerRead
	afterIssuerRead = func(round int) {
		if round != 0 || fired {
			return
		}
		fired = true
		// switch: the new pair is current, the old certificate is previous, "next" is gone.
		secretGeneration(t, dir, "..gen_b", map[string][]byte{
			issuer.CertFile: next[issuer.CertFile], issuer.KeyFile: next[issuer.KeyFile],
			issuer.PreviousCertFile: old[issuer.CertFile]})
		for _, n := range []string{issuer.NextCertFile, issuer.NextKeyFile} {
			if err := os.Remove(filepath.Join(dir, n)); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(filepath.Join("..data", issuer.PreviousCertFile), filepath.Join(dir, issuer.PreviousCertFile)); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterIssuerRead = was })
	l := loadIssuer(providedConfig(dir), time.Now())
	if l.ca.Unavailable != nil || l.ca.Previous == nil || len(l.ca.Trusted) != 2 ||
		issuer.Fingerprint(l.ca.Cert) != fingerprintOf(next[issuer.CertFile]) ||
		issuer.Fingerprint(l.ca.Previous) != fingerprintOf(old[issuer.CertFile]) {
		t.Fatalf("not wholly the new generation: unavailable %v, previous %v, trusted %d\n%s",
			l.ca.Unavailable, l.ca.Previous != nil, len(l.ca.Trusted), strings.Join(l.lines, "\n"))
	}
}

// init-issuing-ca and rotate-issuing-ca write nothing where port49 doesn't write, and say where to go.
func TestTheIssuingCACommandsRefuseAProvidedFolder(t *testing.T) {
	state := stateDir(t)
	cfg := providedConfig(t.TempDir())
	cfg.Broker.StateDir = state
	load := func(string) (config.Config, error) { return cfg, nil }
	for _, op := range []string{"init-issuing-ca", "rotate-issuing-ca"} {
		var out, errb bytes.Buffer
		code := issuerCmd("port49-broker", op, "x.yaml", load, nil, &out, &errb)
		if code != 1 || out.Len() != 0 || !strings.Contains(errb.String(), "port49d key issuing-ca") ||
			!strings.Contains(errb.String(), cfg.Broker.IssuingCADir) {
			t.Errorf("%s: %d %q %q", op, code, out.String(), errb.String())
		}
		if ents, _ := os.ReadDir(state); len(ents) != 0 {
			t.Errorf("%s wrote into state_dir", op)
		}
		if ents, _ := os.ReadDir(cfg.Broker.IssuingCADir); len(ents) != 0 {
			t.Errorf("%s wrote into issuing_ca_dir", op)
		}
	}
}

// Nothing of the CA comes from broker.state_dir when broker.issuing_ca_dir is set: another CA left
// there is not read, neither its certificate nor its key.
func TestAProvidedIssuingCAIsReadFromItsFolderAlone(t *testing.T) {
	mine, stale := caFiles(t), caFiles(t)
	state := stateDir(t)
	for name, b := range stale {
		if err := os.WriteFile(filepath.Join(state, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := providedConfig(secretVolume(t, mine))
	cfg.Broker.StateDir = state
	l := loadIssuer(cfg, time.Now())
	if l.ca.Unavailable != nil || issuer.Fingerprint(l.ca.Cert) != fingerprintOf(mine[issuer.CertFile]) {
		t.Fatalf("the CA in use is not the folder's: %v", l.ca.Unavailable)
	}
}
