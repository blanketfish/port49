package port49d

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/oidc"
	"github.com/blanketfish/port49/internal/store/memory"
)

const adminLine = "no attestation roots are loaded, so every admin operation will be refused until they are. " +
	"Set broker.identity.per_login_mfa.hardware_key_touch.attestation_roots_file to Yubico's roots file and " +
	"restart the process after checking that the store is reachable, because a start waits for it, or fix the file it names and reload (the broker's log from its start says what is " +
	"wrong with it)"

// adminPolicy gives alice an admin-level right; plainPolicy gives her none.
var (
	plainPolicy = policyWithGroups
	adminPolicy = strings.Replace(policyWithGroups, "username: alice, token_ttl: 60s}",
		"username: alice, token_ttl: 60s, api: [revoke_others]}", 1)
)

// startSays builds the broker as a start does, with the roots file at rootsFile ("" for none
// configured), and returns what it printed.
func startSays(t *testing.T, policyBody, rootsFile string) string {
	t.Helper()
	rig := newReloadRig(t, policyBody)
	cfg := rig.cfg
	if rootsFile != "" {
		cfg.Broker.Identity = &oidc.Config{X509AnchorFile: cfg.Broker.ClientCAFile, Timing: oidc.DefaultTiming,
			PerLoginMFA: &oidc.PerLoginMFA{AttestationRootsFile: rootsFile}}
	}
	var out syncBuffer
	defer func(w io.Writer) { stderr = w }(stderr)
	stderr = &out
	if _, _, err := buildBroker(cfg, "inventory_file "+cfg.InventoryFile, memory.New(time.Now), seedMinter(),
		decision.NewJSONLines(io.Discard), rig.m); err != nil {
		t.Fatalf("the start refused: %v", err)
	}
	return out.String()
}

// shippedRootsCopy is the real shipped file where the broker's file check accepts it.
func shippedRootsCopy(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../packaging/yubico/yubico-piv-attestation-roots.pem")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(safeDir(t), "yubico-piv-attestation-roots.pem")
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// The start says it once where a subject holds an admin right and no roots are loaded, and says
// nothing where roots are loaded or no subject could use them. The start is never refused.
func TestTheStartSaysWhenAdminCallsHaveNoAttestationRoots(t *testing.T) {
	say := func(s string) int { return strings.Count(s, "port49d: "+adminLine+"\n") }

	if out := startSays(t, adminPolicy, ""); say(out) != 1 {
		t.Errorf("an admin subject and no roots configured: said %d times, want once:\n%s", say(out), out)
	}
	missing := filepath.Join(safeDir(t), "no-such-file.pem")
	if out := startSays(t, adminPolicy, missing); say(out) != 1 || !strings.Contains(out, missing) {
		t.Errorf("an admin subject and an unreadable roots file: said %d times (want once), and one line names the file:\n%s", say(out), out)
	}
	shipped := shippedRootsCopy(t)
	if out := startSays(t, adminPolicy, shipped); say(out) != 0 || !strings.Contains(out, "verifies attestations against "+shipped) {
		t.Errorf("an admin subject with the shipped roots loaded: said %d times (want 0), want the roots line:\n%s", say(out), out)
	}
	if out := startSays(t, plainPolicy, ""); say(out) != 0 {
		t.Errorf("no subject holds an admin right: said %d times, want none:\n%s", say(out), out)
	}
}
