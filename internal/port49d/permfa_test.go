package port49d

import (
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/oidc"
	"github.com/blanketfish/port49/internal/pivattest"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/testpki"
)

func TestAnUnusableAttestationRootsFileNeverRefusesTheStart(t *testing.T) {
	dir := t.TempDir()
	var said []string
	say := func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }

	if v := loadPerLoginMFA("port49-broker", nil, say); v != nil {
		t.Fatalf("no per_login_mfa configured: %+v", v)
	}
	for name, content := range map[string]string{"missing": "", "notpem": "not a certificate"} {
		path := filepath.Join(dir, name+".pem")
		if name != "missing" {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		said = nil
		v := loadPerLoginMFA("port49-broker", &oidc.PerLoginMFA{AttestationRootsFile: path}, say)
		if v == nil || v.Anchors != nil || len(said) != 1 || !strings.Contains(said[0], path) {
			t.Fatalf("%s: verifiers %+v, said %q: want touch unavailable and one line naming the file", name, v, said)
		}
		// In plain words: what is wrong, what it costs, and where to copy the file from.
		for _, w := range []string{"cannot be used", "admin operations", "copy Yubico's roots to that path",
			"/usr/share/port49/yubico-piv-attestation-roots.pem", "mode 0644", "systemctl reload port49-broker"} {
			if !strings.Contains(said[0], w) {
				t.Errorf("%s: the line lacks %q: %s", name, w, said[0])
			}
		}
	}

	root, err := testpki.NewCA("roots", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "good.pem")
	if err := os.WriteFile(good, root.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := loadPerLoginMFA("port49-broker", &oidc.PerLoginMFA{AttestationRootsFile: good, AMR: []string{"hwk"}}, say); v == nil ||
		v.Anchors == nil || len(v.AMR) != 1 {
		t.Fatalf("a good roots file: %+v", v)
	}
}

func rootsPEM(t *testing.T, cn string) (pem []byte, pool *pivattest.Anchors) {
	t.Helper()
	ca, err := testpki.NewCA(cn, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	a, err := pivattest.ParseAnchors(ca.PEM())
	if err != nil {
		t.Fatal(err)
	}
	return ca.PEM(), &a
}

// A SIGHUP re-reads attestation_roots_file: a replaced file is in force at once, a file that
// cannot be used keeps the roots already held and says so in one line, and nothing else of
// the verifiers changes.
func TestSIGHUPReReadsTheAttestationRoots(t *testing.T) {
	path := filepath.Join(t.TempDir(), "roots.pem")
	oldPEM, oldRoots := rootsPEM(t, "old root")
	newPEM, newRoots := rootsPEM(t, "new root")
	write := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var said []string
	say := func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	pol := func() *policy.Policy { return nil }
	cfg := &oidc.PerLoginMFA{AttestationRootsFile: path, AMR: []string{"hwk"}, ACRValues: "acr-x"}
	write(oldPEM)
	b := &broker.Broker{PerLoginMFA: loadPerLoginMFA("port49-broker", cfg, say)}
	if b.PerLoginMFA.Anchors == nil || !b.PerLoginMFA.Anchors.Roots.Equal(oldRoots.Roots) {
		t.Fatal("the roots at start are not the file's")
	}

	write(newPEM)
	said = nil
	reloadAttestationRoots("port49-broker", cfg, b, pol, say)
	if !b.PerLoginMFA.Anchors.Roots.Equal(newRoots.Roots) || b.PerLoginMFA.Anchors.Roots.Equal(oldRoots.Roots) {
		t.Fatal("a SIGHUP did not put the replaced roots file in force")
	}
	if len(b.PerLoginMFA.AMR) != 1 || b.PerLoginMFA.ACRValues != "acr-x" {
		t.Fatalf("the swap changed the other verifier settings: %+v", b.PerLoginMFA)
	}
	if len(said) != 1 || !strings.Contains(said[0], path) || !strings.Contains(said[0], "re-read: 1 roots (was 1)") {
		t.Fatalf("a good reload said %q, want one line naming the file and the root counts", said)
	}

	// Unusable files keep the roots in force, and say so once.
	held := b.PerLoginMFA.Anchors
	v1, _, err := testpki.V1Certificate("old server", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	notCA := append(slices.Clone(newPEM), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: v1.Raw})...)
	for name, body := range map[string][]byte{"not PEM": []byte("not a certificate"), "empty": {}, "missing": nil,
		"a root that is not a CA": notCA} {
		if body == nil {
			_ = os.Remove(path)
		} else {
			write(body)
		}
		said = nil
		reloadAttestationRoots("port49-broker", cfg, b, pol, say)
		if b.PerLoginMFA.Anchors != held {
			t.Errorf("%s: the roots in force were replaced", name)
		}
		if len(said) != 1 || !strings.Contains(said[0], "keeping the attestation roots already in force") ||
			!strings.Contains(said[0], path) {
			t.Errorf("%s: said %q, want one line naming the file and that the old roots are kept", name, said)
		}
	}

	// No roots file configured: nothing read, nothing said.
	said = nil
	reloadAttestationRoots("port49-broker", &oidc.PerLoginMFA{}, b, pol, say)
	reloadAttestationRoots("port49-broker", nil, b, pol, say)
	if len(said) != 0 || b.PerLoginMFA.Anchors != held {
		t.Errorf("with no roots file: said %q", said)
	}
}

// The reloader runs every function added for a SIGHUP, in the order added.
func TestAddHUPChains(t *testing.T) {
	r := &reloader{}
	var order []string
	r.addHUP(func() { order = append(order, "first") })
	r.addHUP(func() { order = append(order, "second") })
	r.onHUP()
	if strings.Join(order, ",") != "first,second" {
		t.Fatalf("order %v", order)
	}
}

// The line names the process that is running, and says which change needs a reload and which a restart:
// a reload re-reads the file at the path the process started with, and nothing else.
func TestTheRootsFaultNamesTheRunningProcessAndWhenToRestart(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "roots.pem")
	for _, proc := range []string{"port49-broker", "port49d"} {
		var said []string
		loadPerLoginMFA(proc, &oidc.PerLoginMFA{AttestationRootsFile: missing},
			func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) })
		if len(said) != 1 {
			t.Fatalf("%s: said %q", proc, said)
		}
		other := map[string]string{"port49-broker": "port49d", "port49d": "port49-broker"}[proc]
		for _, w := range []string{"systemctl reload " + proc, "restart " + proc, "a reload re-reads only the path it started with"} {
			if !strings.Contains(said[0], w) {
				t.Errorf("%s: the line lacks %q: %s", proc, w, said[0])
			}
		}
		if strings.Contains(said[0], other) {
			t.Errorf("%s: the line names %s: %s", proc, other, said[0])
		}
	}
}

// With no roots loaded at start (the file was missing), a failed reload must not say old roots are kept:
// admin calls stay refused. Once the file is put at the path already configured, a reload loads it.
func TestAFailedReloadWithNoRootsLoadedSaysAdminCallsStayRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "roots.pem")
	cfg := &oidc.PerLoginMFA{AttestationRootsFile: path}
	var said []string
	say := func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	b := &broker.Broker{PerLoginMFA: loadPerLoginMFA("port49-broker", cfg, say)}
	if b.PerLoginMFA.Anchors != nil {
		t.Fatal("roots loaded from a missing file")
	}
	said = nil
	reloadAttestationRoots("port49-broker", cfg, b, func() *policy.Policy { return nil }, say)
	if len(said) != 1 || !strings.Contains(said[0], "no attestation roots are loaded, so admin operations stay refused") ||
		strings.Contains(said[0], "keeping") || !strings.Contains(said[0], path) {
		t.Fatalf("said %q, want one line that no roots are loaded and admin operations stay refused", said)
	}
	pem, _ := rootsPEM(t, "late root")
	if err := os.WriteFile(path, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	said = nil
	reloadAttestationRoots("port49-broker", cfg, b, func() *policy.Policy { return nil }, say)
	if b.PerLoginMFA.Anchors == nil || len(said) != 1 || !strings.Contains(said[0], "re-read: 1 roots (was 0)") {
		t.Fatalf("a file put at the configured path was not loaded by a reload: %q", said)
	}
}

// A reload does not read the config file again. The process holds the identity block it started with, so
// a changed attestation_roots_file setting is not seen until a restart: the docs say restart for that and
// reload only for a file at the path already configured. This pins only that the reload's own wiring
// (addAttestationRootsReload) uses the identity block it was given; the running-broker test
// TestPort49BrokerReReadsItsAttestationRootsAtSIGHUP pins that a rewritten config file is not followed.
func TestAReloadKeepsTheRootsPathTheProcessStartedWith(t *testing.T) {
	dir := t.TempDir()
	oldPath, newPath := filepath.Join(dir, "old.pem"), filepath.Join(dir, "new.pem")
	oldPEM, oldRoots := rootsPEM(t, "old root")
	newPEM, _ := rootsPEM(t, "new root")
	for p, b := range map[string][]byte{oldPath: oldPEM, newPath: newPEM} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	started := &oidc.Config{PerLoginMFA: &oidc.PerLoginMFA{AttestationRootsFile: oldPath}}
	var said []string
	say := func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	b := &broker.Broker{PerLoginMFA: loadPerLoginMFA("port49-broker", started.PerLoginMFA, say)}
	r := &reloader{}
	r.addAttestationRootsReload("port49-broker", started, b, func() *policy.Policy { return nil }, say)
	// The operator edits port49-broker.yaml to name newPath and sends SIGHUP. The edit is never read.
	said = nil
	r.onHUP()
	if !b.PerLoginMFA.Anchors.Roots.Equal(oldRoots.Roots) {
		t.Fatal("a reload moved to the path in an edited config; the docs say a changed setting needs a restart")
	}
	if len(said) != 1 || !strings.Contains(said[0], oldPath) || strings.Contains(said[0], newPath) {
		t.Fatalf("the reload said %q, want it to name the path the process started with", said)
	}
}

// loadPerLoginMFA is loadPerLoginMFAUnder for a broker that does not require a touch to issue.
func loadPerLoginMFA(proc string, cfg *oidc.PerLoginMFA, say func(string, ...any)) *broker.MFAVerifiers {
	return loadPerLoginMFAUnder(proc, cfg, false, say)
}

// With the setting on and roots that cannot be used, every line that names the fault (the start's, a reload's
// and check-config's) says that no one can log in; with it off, none does, and the admin words stay.
func TestAnUnusableRootsFileSaysNoOneCanLogInWhenTheTouchIsRequired(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "roots.pem")
	const words = "no one can log in: require_hardware_key_touch is on"
	for _, on := range []bool{true, false} {
		var said []string
		say := func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
		cfg := &oidc.PerLoginMFA{AttestationRootsFile: missing}
		b := &broker.Broker{PerLoginMFA: loadPerLoginMFAUnder("port49-broker", cfg, on, say), RequireHardwareKeyTouch: on}
		reloadAttestationRoots("port49-broker", cfg, b, func() *policy.Policy { return nil }, say)
		check := attestationRootsWarning(config.Config{Role: config.RoleBroker, Broker: &config.BrokerConfig{Identity: &oidc.Config{
			PerLoginMFA: cfg, Issuance: &oidc.Issuance{RequireHardwareKeyTouch: on}}}})
		lines := append(said, check)
		if len(lines) != 3 {
			t.Fatalf("on=%v: %d lines: %q", on, len(lines), lines)
		}
		for i, l := range lines {
			if got := strings.Contains(l, words); got != on {
				t.Errorf("on=%v, line %d: says %q: %v: %s", on, i, words, got, l)
			}
			if !strings.Contains(l, "admin operations") {
				t.Errorf("on=%v, line %d lost the admin words: %s", on, i, l)
			}
		}
	}
}

// With require_hardware_key_touch on and a certificate verifier for people also listed, check-config and the
// start say that the setting does not reach a certificate from the organization's own CA (decision 77
// ruling 6). With either absent they say nothing.
func TestTheTouchSettingSaysItDoesNotReachAnX509Verifier(t *testing.T) {
	cfg := func(x509 string, require bool) config.Config {
		return config.Config{Role: config.RoleBroker, Broker: &config.BrokerConfig{Identity: &oidc.Config{
			X509AnchorFile: x509, Issuance: &oidc.Issuance{RequireHardwareKeyTouch: require}}}}
	}
	got := issueTouchX509Notice(cfg("/etc/port49/clients-ca.pem", true))
	for _, want := range []string{"require_hardware_key_touch", "certificate", "your own CA", "not port49's to issue", "does not require a security key"} {
		if !strings.Contains(got, want) {
			t.Errorf("the notice lacks %q: %s", want, got)
		}
	}
	for name, c := range map[string]config.Config{"no x509": cfg("", true), "setting off": cfg("/a.pem", false),
		"no issuance": {Broker: &config.BrokerConfig{Identity: &oidc.Config{X509AnchorFile: "/a.pem"}}}, "no broker": {}} {
		if w := issueTouchX509Notice(c); w != "" {
			t.Errorf("%s: %s", name, w)
		}
	}
}

// The shipped roots, taken as the default, are said at the start when they load, and said nothing of when they are
// not there and nothing needs them. With a touch required, or a path the config wrote, a missing file is still said.
func TestADefaultRootsFileThatIsNotThereIsQuietUnlessSomethingNeedsIt(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "yubico.pem")
	var said []string
	say := func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	cfg := &oidc.PerLoginMFA{AttestationRootsFile: missing, RootsDefault: true}

	if v := loadPerLoginMFAUnder("port49-broker", cfg, false, say); v == nil || v.Anchors != nil || len(said) != 0 {
		t.Fatalf("a default file that is not there: %+v, said %q", v, said)
	}
	check := config.Config{Role: config.RoleBroker, Broker: &config.BrokerConfig{Identity: &oidc.Config{PerLoginMFA: cfg}}}
	if w := attestationRootsWarning(check); w != "" {
		t.Fatalf("check-config warned of a default nothing needs: %s", w)
	}
	said = nil
	loadPerLoginMFAUnder("port49-broker", cfg, true, say)
	if len(said) != 1 || !strings.Contains(said[0], missing) {
		t.Fatalf("a required touch with the default missing: %q", said)
	}
	said = nil
	loadPerLoginMFAUnder("port49-broker", &oidc.PerLoginMFA{AttestationRootsFile: missing}, false, say)
	if len(said) != 1 {
		t.Fatalf("a path the config wrote: %q", said)
	}
	root, err := testpki.NewCA("roots", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(missing, root.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	said = nil
	if v := loadPerLoginMFAUnder("port49-broker", cfg, false, say); v == nil || v.Anchors == nil || len(said) != 1 ||
		!strings.Contains(said[0], "verifies attestations against "+missing) {
		t.Fatalf("the default file is there: %+v, said %q", v, said)
	}
}
