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
	} else if strings.Contains(l.ca.Unavailable.Error(), "is missing") || !strings.Contains(l.ca.Unavailable.Error(), "is not usable") {
		// the reason is the mode, never "missing": a file that can't be read is not a file that isn't there
		t.Errorf("a 0444 key is refused as %v", l.ca.Unavailable)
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

// A broker whose CA comes from a folder doesn't start without a usable one, so an emptied Secret can't spread
// through a rolling restart. A CA that has expired or is not valid yet still starts: refusing it would block
// the rotation that replaces it. The same faults in broker.state_dir start, as they always did.
func TestAProvidedCAThatCantBeUsedStopsTheStart(t *testing.T) {
	now := time.Now()
	good := caFiles(t)
	other := caFiles(t)
	expired, future := map[string][]byte{}, map[string][]byte{}
	c, k, err := issuer.New(now.AddDate(-6, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	expired[issuer.CertFile], expired[issuer.KeyFile] = c, k
	if c, k, err = issuer.New(now.AddDate(10, 0, 0)); err != nil {
		t.Fatal(err)
	}
	future[issuer.CertFile], future[issuer.KeyFile] = c, k
	with := func(files map[string][]byte, name string, b []byte, drop ...string) map[string][]byte {
		m := map[string][]byte{}
		for n, v := range files {
			m[n] = v
		}
		for _, d := range drop {
			delete(m, d)
		}
		if name != "" {
			m[name] = b
		}
		return m
	}
	for _, c := range []struct {
		name    string
		files   map[string][]byte
		refused bool
	}{
		{"a good CA", good, false},
		{"no certificate", with(good, "", nil, issuer.CertFile), true},
		{"no key", with(good, "", nil, issuer.KeyFile), true},
		{"a key that is another CA's", with(good, issuer.KeyFile, other[issuer.KeyFile]), true},
		{"a certificate that is not one", with(good, issuer.CertFile, []byte("not a certificate\n")), true},
		{"an empty certificate", with(good, issuer.CertFile, []byte{}), true},
		{"an empty key", with(good, issuer.KeyFile, []byte{}), true},
		{"an expired CA", expired, false},
		{"a CA not valid yet", future, false},
	} {
		dir := secretVolume(t, c.files)
		cfg := providedConfig(dir)
		err := refuseUnusableCA(loadIssuer(cfg, now), issuerSource{dir: dir, provided: true})
		if c.refused {
			if err == nil || !strings.Contains(err.Error(), "the issuing CA in broker.issuing_ca_dir ("+dir+") can't be used") ||
				!strings.Contains(err.Error(), "so don't restart those") {
				t.Errorf("%s: %v", c.name, err)
			}
			if err != nil && strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Errorf("%s: the refusal holds a key", c.name)
			}
		} else if err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		// The same faults in state_dir start, as today.
		state := stateDir(t)
		for n, b := range c.files {
			if err := os.WriteFile(filepath.Join(state, n), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		scfg := providedConfig("")
		scfg.Broker.StateDir = state
		if err := refuseUnusableCA(loadIssuer(scfg, now), issuerSource{dir: state}); err != nil {
			t.Errorf("%s in state_dir: %v", c.name, err)
		}
	}
	if refuseUnusableCA(nil, issuerSource{dir: "/x", provided: true}) != nil {
		t.Error("a broker with no issuance was refused")
	}
}

// A staged or previous file that can't be read is said, with the reason, and is not trusted: it is not counted as missing and skipped in silence.
func TestAnUnreadableNextOrPreviousFileIsSaidAndNotSkipped(t *testing.T) {
	files := caFiles(t)
	nextCert, nextKey := caFiles(t), 0
	_ = nextKey
	files[issuer.NextCertFile] = nextCert[issuer.CertFile]
	dir := secretVolume(t, files)
	if err := os.Chmod(filepath.Join(dir, "..gen_a", issuer.NextCertFile), 0o666); err != nil { // group and others may write: refused by the secret-file rule
		t.Fatal(err)
	}
	l := loadIssuer(providedConfig(dir), time.Now())
	text := strings.Join(l.lines, "\n")
	if !strings.Contains(text, issuer.NextCertFile+" is not usable") {
		t.Errorf("an unreadable %s is not said:\n%s", issuer.NextCertFile, text)
	}
}
