package port49d

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/secretref"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
)

// mustPolicy is the policy cfg names, compiled as a start does.
func mustPolicy(t *testing.T, cfg config.Config) *policy.Policy {
	t.Helper()
	pol, err := loadPolicy(cfg, "inventory_file x")
	if err != nil {
		t.Fatal(err)
	}
	return pol
}

// absentKeyPolicy is minimalPolicy with key k's secret in a variable nobody sets.
func absentKeyPolicy() string {
	return strings.Replace(minimalPolicy, "env:PORT49_KEY_RUN", "env:PORT49_KEY_ABSENT", 1)
}

// A key fault ends a cold start at once on etcd that does not answer: before ruling 1 it waited start_timeout.
func TestAKeyFaultIsRefusedBeforeTheStoreWait(t *testing.T) {
	daemonCfg, proxy, _ := etcdSplitServerWith(t, absentKeyPolicy(), nil)
	proxy.Hang(true)
	begun := time.Now()
	out, err := runExpectingRefusal(t, daemonCfg)
	if err == nil || !strings.Contains(err.Error(), "keys.k version 1 secret_ref") {
		t.Fatalf("%v\n%s", err, out)
	}
	if took := time.Since(begun); took > 5*time.Second {
		t.Fatalf("the refusal took %v: the start waited for the store", took)
	}
	if strings.Contains(out, "not answering") || strings.Contains(out, "store:") {
		t.Fatalf("the start spoke to the store first:\n%s", out)
	}
}

// After a store gone (again), the same fault is said at once: the run never reaches the store's unbounded wait.
func TestARunAfterAStoreGoneNamesAKeyFaultAtOnce(t *testing.T) {
	daemonCfg, proxy, _ := etcdSplitServerWith(t, absentKeyPolicy(), nil)
	proxy.Hang(true)
	var out syncBuffer
	defer func(w io.Writer) { stderr = w }(stderr)
	stderr = &out
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	hup := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() {
		done <- runOnce(ctx, daemonCfg, hup, true, newProcessLog(stdout), crypt.NewLedger(), newKeyAlarm(), store.NewMarks(),
			&directoryCache{fresh: store.NewFreshness(time.Now), fatal: make(chan error, 1)},
			newRestoreFloor(stderr, time.Now), &healthState{}, &writeState{}, nil)
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "keys.k version 1 secret_ref") {
			t.Fatalf("%v\n%s", err, out.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("a run after a store gone waited for the store instead of naming the key:\n%s", out.String())
	}
	if strings.Contains(out.String(), "store:") {
		t.Fatalf("the run spoke to the store first:\n%s", out.String())
	}
}

// The policy's lines come before the store's: a notice for an accept version with no retire_after precedes
// "at or above the floor".
func TestTheStartSaysThePolicyBeforeTheStore(t *testing.T) {
	policyBody := strings.Replace(minimalPolicy, runKeys, "keys:\n  k:\n    current: {version: 2, secret_ref: env:PORT49_KEY_RUN}\n"+
		"    accept: [{version: 1, secret_ref: env:PORT49_KEY_RUN}]\n"+labKeyRun, 1)
	daemonCfg, _, _ := etcdSplitServerWith(t, policyBody, nil)
	var out syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, io.Discard
	startSplitDaemon(t, daemonCfg, &out, 1)
	s := out.String()
	notice, floor := strings.Index(s, "has no retire_after"), strings.Index(s, "at or above the floor")
	if notice < 0 || floor < 0 || notice > floor {
		t.Fatalf("the policy's notice (%d) must precede the store's floor line (%d):\n%s", notice, floor, s)
	}
}

// The in-process broker serves the policy preflight compiled, said once: the fail-closed count line of
// failclosed_test.go's fixture appears exactly once in a start.
func TestTheInProcessBrokerSaysItsPolicyOnce(t *testing.T) {
	b := brokerConfig(t, failClosedPolicy(refusedRole, "")).Broker
	cfgPath := writeRunConfigWith(t, b, junosFleet(2), "")
	var out syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, io.Discard
	_, stop := startDaemon(t, cfgPath, &out)
	stop()
	if n := strings.Count(out.String(), "policy: 1 "+countLine); n != 1 {
		t.Fatalf("the policy's fail-closed line was said %d times:\n%s", n, out.String())
	}
}

// A missing client_ca_file is said in check mode as the start says it (broker.LoadTLSAnchor's own wraps).
func TestReadBrokerFilesInCheckModeSaysWhatTheStartSaysOfAMissingClientCA(t *testing.T) {
	cfg := brokerConfig(t, minimalPolicy)
	if err := os.Remove(cfg.Broker.ClientCAFile); err != nil {
		t.Fatal(err)
	}
	_, start := readBrokerFiles(cfg, false)
	_, check := readBrokerFiles(cfg, true)
	if len(start) != 1 || len(check) == 0 {
		t.Fatalf("start %v, check %v", start, check)
	}
	if check[0].Error() != start[0].Error() {
		t.Fatalf("check: %v\n start: %v", check[0], start[0])
	}
}

// preflight in check mode reports the broker's TLS key, a device key and the RFC 9887 key, all three, in the
// start's words.
func TestPreflightInCheckModeReportsEveryLastStageFault(t *testing.T) {
	t.Setenv("PORT49_KEY_RUN", "unused")
	dir := safeDir(t)
	keyFile := filepath.Join(dir, "device.key")
	body := strings.Replace(minimalPolicy, runKeys, "keys:\n  k:\n    current: {version: 1, secret_ref: file:"+keyFile+"}\n"+labKeyRun, 1)
	cfg := brokerConfig(t, body)
	p := writeDevicePKI(t)
	tc := p.listenerCfg()
	cfg.TLSListener = &tc
	cfg.KeySecretRefs = secretref.Allowance{EnvPrefix: "PORT49_KEY_", FileDir: dir}.WithDefaults()
	cfg.Inventory.Devices = nil
	for _, path := range []string{cfg.Broker.TLSKeyFile, p.keyFile} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	// What the start says of each, with the real resolver and the key file absent.
	_, berrs := readBrokerFiles(cfg, false)
	_, _, terr := readTLSFiles(tc, false)
	_, kerr := newLiveKeys(secretref.New(), cfg.KeySecretRefs).build(mustPolicy(t, cfg))
	if len(berrs) != 1 || terr == nil || kerr == nil {
		t.Fatalf("the start's faults: %v, %v, %v", berrs, terr, kerr)
	}
	cfg.Secrets = secretref.NewChecking()
	_, errs := preflight(cfg, "inventory_file x", true, metrics.New(prometheus.NewRegistry()))
	if len(errs) != 3 {
		t.Fatalf("want 3 faults, got %d: %v", len(errs), errs)
	}
	for i, want := range []string{berrs[0].Error(), policyKey(cfg) + " " + cfg.Policy.File + ": " + kerr.Error(), terr.Error()} {
		if errs[i].Error() != want {
			t.Errorf("fault %d:\n check %v\n start %s", i, errs[i], want)
		}
	}
}
