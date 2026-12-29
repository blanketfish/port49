package port49d

import (
	"bytes"
	"context"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/policy"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

const (
	nobody       = ""
	onePerson    = ", api: [revoke_others]"
	twoPeople    = onePerson + "}, {name: t, principal: [\"user:bob@example.com\"], username: bob, token_ttl: 60s, api: [revoke_others]"
	noAdminLine  = "port49d: policy: no_admin: nobody can end another person's access, for instance when a laptop is stolen"
	oneAdminLine = "port49d: policy: one_admin_person: the only admin is user:alice@example.com"
)

// peoplePolicy is minimalPolicy, which names nobody who can end another person's access, with api added to its subject (and, for twoPeople, a second subject).
func peoplePolicy(api string) string {
	return strings.Replace(minimalPolicy, "token_ttl: 60s}]", "token_ttl: 60s"+api+"}]", 1)
}

func noAdminGauge(rig *reloadRig) float64 { return testutil.ToFloat64(rig.m.PolicyNoAdmin) }

// A reload to a policy with no admin is served as any other, says so once when it becomes true, sets
// port49_policy_no_admin, and says nothing again at the reloads after it (spec §12; decision 86).
func TestAReloadToNoAdminIsServedSaidOnceAndGauged(t *testing.T) {
	rig := newReloadRig(t, peoplePolicy(twoPeople))
	rig.pollTwice()
	if strings.Contains(rig.out.String(), "no_admin") || noAdminGauge(rig) != 0 {
		t.Fatalf("said with admins in force:\n%s", rig.out.String())
	}
	swapTo(t, rig, peoplePolicy(nobody))
	if n := strings.Count(rig.out.String(), noAdminLine); n != 1 || noAdminGauge(rig) != 1 {
		t.Fatalf("said %d times, gauge %v:\n%s", n, noAdminGauge(rig), rig.out.String())
	}
	if !strings.Contains(rig.out.String(), "policy reloaded") || rig.r.live.Load().Admins() != policy.NoAdmin {
		t.Fatalf("the policy with no admin is not the one in force:\n%s", rig.out.String())
	}
	swapTo(t, rig, peoplePolicy(nobody)+"# comment\n")
	if n := strings.Count(rig.out.String(), noAdminLine); n != 1 {
		t.Fatalf("said again at the next reload (%d):\n%s", n, rig.out.String())
	}
	swapTo(t, rig, peoplePolicy(twoPeople))
	if noAdminGauge(rig) != 0 {
		t.Fatalf("gauge %v with admins back", noAdminGauge(rig))
	}
	swapTo(t, rig, peoplePolicy(nobody))
	if n := strings.Count(rig.out.String(), noAdminLine); n != 2 {
		t.Fatalf("lost and lost again said %d times, want 2:\n%s", n, rig.out.String())
	}
}

// One named person alone is a line and no gauge.
func TestOnePersonAloneIsSaidWithNoGauge(t *testing.T) {
	rig := newReloadRig(t, peoplePolicy(twoPeople))
	rig.pollTwice()
	swapTo(t, rig, peoplePolicy(onePerson))
	if !strings.Contains(rig.out.String(), oneAdminLine) || noAdminGauge(rig) != 0 {
		t.Fatalf("gauge %v:\n%s", noAdminGauge(rig), rig.out.String())
	}
}

// The start and check-config say it through one function, and the gauge has no label to name a person in.
func TestReportAdminsSaysTheStateWithAnUnlabelledGauge(t *testing.T) {
	m := metrics.New(prometheus.NewRegistry())
	var out bytes.Buffer
	reportAdmins(&out, "port49d", mustPolicy(t, brokerConfig(t, peoplePolicy(nobody))), m)
	if !strings.Contains(out.String(), noAdminLine) || testutil.ToFloat64(m.PolicyNoAdmin) != 1 {
		t.Fatalf("%q", out.String())
	}
	if n := testutil.CollectAndCount(m.PolicyNoAdmin); n != 1 {
		t.Fatalf("%d series", n)
	}
}

// A broker held at start by a refused policy and then given one that passes says what the policy it serves holds, and sets the
// gauge, as a start does (spec §12; decision 86). Held, it has said nothing of the file on disk.
func TestAHeldStartSaysNoAdminOnceThePolicyPassesTheGuard(t *testing.T) {
	var out syncBuffer
	defer func(w io.Writer) { stderr = w }(stderr)
	stderr = &out
	cfg := brokerConfig(t, minimalPolicy)
	cfg.MaxRemovedPercent = 20
	cfg.Policy.WatchInterval = 20 * time.Millisecond
	cfg.Stores.Session.Etcd = &config.EtcdConfig{CallTimeout: time.Second}
	good, err := parseBundle(cfg, []byte(minimalPolicy), cfg.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	refused, err := parseBundle(cfg, []byte(quarantiningLeaf1), cfg.Inventory)
	if err != nil {
		t.Fatal(err)
	}
	recorded := judgedAt{rec: etcdstore.JudgedRecord{Bundle: good.Bundle, Policy: good.Raw()}, ok: true}
	m := metrics.New(prometheus.NewRegistry())
	live := policy.NewLive(refused)
	writePolicyFile(t, cfg.Policy.File, quarantiningLeaf1)
	done := make(chan error, 1)
	go func() { done <- passGuardAtStart(context.Background(), cfg, recorded, live, "inventory_file x", m) }()
	waitFor(t, &out, "policy")
	time.Sleep(100 * time.Millisecond)
	if strings.Contains(out.String(), "no_admin") || testutil.ToFloat64(m.PolicyNoAdmin) != 0 {
		t.Fatalf("said while held:\n%s", out.String())
	}
	writePolicyFile(t, cfg.Policy.File, minimalPolicy)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the guard never let the start go on:\n%s", out.String())
	}
	if n := strings.Count(out.String(), "port49d: policy: no_admin: "); n != 1 || testutil.ToFloat64(m.PolicyNoAdmin) != 1 {
		t.Fatalf("said %d times, gauge %v:\n%s", n, testutil.ToFloat64(m.PolicyNoAdmin), out.String())
	}
}

// A reload that is refused changes nothing it has not judged: a policy with no admin that the reload refuses for another reason
// leaves the gauge and the log as they were, and the one that passes moves them.
func TestARefusedReloadDoesNotMoveTheNoAdminGauge(t *testing.T) {
	rig := newReloadRig(t, peoplePolicy(twoPeople))
	rig.pollTwice()
	// It parses, and the reload refuses it: it takes the only device out of service.
	refused := unmappedLevel + strings.Replace(peoplePolicy(nobody), "privilege: admin", "privilege: unmapped", 1)
	rig.write(t, refused)
	rig.pollTwice()
	if !strings.Contains(rig.out.String(), "refused") {
		t.Fatalf("the reload was not refused:\n%s", rig.out.String())
	}
	if strings.Contains(rig.out.String(), noAdminLine) || noAdminGauge(rig) != 0 {
		t.Fatalf("a refused policy moved the gauge (%v) or the log:\n%s", noAdminGauge(rig), rig.out.String())
	}
	swapTo(t, rig, peoplePolicy(nobody))
	if noAdminGauge(rig) != 1 || strings.Count(rig.out.String(), noAdminLine) != 1 {
		t.Fatalf("the policy that passes did not move it:\n%s", rig.out.String())
	}
}

// A config and a policy that really pass say so: with two admins and the attestation roots loaded, check-config has no warning,
// and its verdict is "the offline checks pass". The drift tree names no admin, so no test there can say it.
func TestCheckConfigPassesAPolicyWithAdminsAndRoots(t *testing.T) {
	b := brokerConfig(t, peoplePolicy(twoPeople)).Broker
	cfgPath := writeRunConfig(t, b)
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	clientCA := regexp.MustCompile(`(?m)^  identity: \{humans: .*\n`)
	identity := "  identity:\n    humans:\n      - {type: certificate, client_ca_file: " + b.ClientCAFile + "}\n" +
		"    per_login_mfa:\n      hardware_key_touch: {attestation_roots_file: " + shippedRootsCopy(t) + "}\n"
	if !clientCA.Match(raw) {
		t.Fatal("the run config has no client_ca_file to replace")
	}
	if err := os.WriteFile(cfgPath, clientCA.ReplaceAllLiteral(raw, []byte(identity)), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if n := checkConfig(cfgPath, config.RoleDaemon, &out); n != 0 || strings.Contains(out.String(), "warning") ||
		!strings.Contains(out.String(), "the offline checks pass") {
		t.Fatalf("%d refusals:\n%s", n, out.String())
	}
}
