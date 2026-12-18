//go:build linux

package port49d

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/policy"
)

// movedRig is a port49d, or with role broker a port49-broker, that started with inventory.service on the 20 devices of its old
// inventory_file.
func movedRig(t *testing.T, role config.Role) *serviceRig {
	t.Helper()
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.Role = role
	rig.r.proc = procOf(rig.r.cfg)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.receive(rig.doc(t, 1, sitePolicy, 0, atSite("room", 1, 20)...))
	// Nothing from the service is in force yet.
	rig.r.inForce, rig.r.seq, rig.r.docPolicy, rig.r.latest, rig.r.latestRaw = "", 0, "", nil, nil
	rig.r.inForceAt = rig.r.inForceAt.AddDate(-1, 0, 0)
	rig.r.cfg.MaxRemovedPercent, rig.r.cfg.MaxConnectionChanges = 10, 3
	rig.r.onFile = true
	rig.out = &syncBuffer{}
	return rig
}

func TestTheFirstInventoryFromTheServiceIsHeldToTheLimitOnRemovedDevices(t *testing.T) {
	for _, role := range []config.Role{config.RoleDaemon, config.RoleBroker} {
		rig := movedRig(t, role)
		proc, file := procOf(rig.r.cfg), "port49d.yaml"
		if role == config.RoleBroker {
			file = "port49-broker.yaml"
		}
		rig.receive(rig.doc(t, 1, sitePolicy, 0, atSite("room", 1, 16)...))
		out := rig.out.String()
		if n := len(rig.b.Policy.Load().Devices()); n != 20 || !rig.r.onFile {
			t.Fatalf("%s: %d devices: %s", proc, n, out)
		}
		if testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 {
			t.Errorf("%s: no alert", proc)
		}
		inOrder(t, out, proc+" doesn't take the first inventory from port49-inventory", "Logins go on as before", "stolen device",
			"removes 4 of 20 devices", "raise inventory.max_removed_percent in "+file, "Not in the new inventory, perhaps under another name: sw17, sw18, sw19, sw20.",
			"lower it again")
		rig.sighupWith(t, "max_removed_percent: 20")
		if n := len(rig.b.Policy.Load().Devices()); n != 16 || rig.r.onFile || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 0 {
			t.Fatalf("%s: %d devices after the limit was raised: %s", proc, n, rig.out.String())
		}
	}
}

// The service has the same policy, and after the first inventory port49d leaves the counting to it.
func TestTheFirstInventoryFromTheServiceIsHeldToTheLimitOnKeys(t *testing.T) {
	rig := movedRig(t, config.RoleDaemon)
	rig.receive(rig.doc(t, 1, sitePolicy, 0, append(atSite("core", 1, 5), atSite("room", 6, 20)...)...))
	out := rig.out.String()
	if rig.keyOf("sw1") != "k" || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 {
		t.Fatalf("five devices got another key: %s", out)
	}
	inOrder(t, out, "doesn't take the first inventory", "gives 5 devices another shared key", "correct them in your source of truth",
		"set inventory.allow_changes: ", "send SIGHUP", "their logins fail until they match")
	rig.sighupWith(t, "allow_changes: "+rig.idSaid(t))
	if rig.keyOf("sw1") != "core" || rig.r.onFile {
		t.Fatalf("not allowed by its ID: %s", rig.out.String())
	}
	rig.receive(rig.doc(t, 2, sitePolicy, 0, atSite("room", 1, 20)...))
	if rig.keyOf("sw1") != "k" {
		t.Fatalf("port49d counts what the service counted: %s", rig.out.String())
	}
}

func TestAFirstInventoryWithTheSameDevicesIsTakenAndSaid(t *testing.T) {
	rig := movedRig(t, config.RoleDaemon)
	rig.receive(rig.doc(t, 1, sitePolicy, 0, atSite("room", 1, 20)...))
	if rig.r.onFile || rig.r.seq != 1 || !strings.Contains(rig.out.String(), "port49-inventory has the same devices as the inventory_file") {
		t.Fatalf("%s", rig.out.String())
	}
}

// moveToService changes the config at cfgPath from its inventory_file to a service that doesn't answer.
func moveToService(t *testing.T, cfgPath string) *config.InventoryServiceConfig {
	t.Helper()
	svc, _, _ := coldRig(t)
	svc.URL, svc.MirrorDir = "https://127.0.0.1:1", ""
	other := writeServiceRunConfig(t, brokerConfig(t, sitePolicy).Broker, svc, "", "")
	raw, err := os.ReadFile(other)
	if err != nil {
		t.Fatal(err)
	}
	_, service, ok := strings.Cut(string(raw), "\ninventory:\n")
	if !ok {
		t.Fatal("no inventory block")
	}
	old, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, l := range strings.Split(string(old), "\n") {
		if !strings.HasPrefix(l, "inventory_file:") {
			kept = append(kept, l)
		}
	}
	if err := os.WriteFile(cfgPath, []byte(strings.Join(kept, "\n")+"\ninventory:\n"+service), 0o600); err != nil {
		t.Fatal(err)
	}
	return svc
}

// port49d serves at once after the move, with the service down, and again after another restart. An older copy in state_dir, from an
// earlier time with the service, doesn't win over the file.
func TestAMoveToTheServiceStartsOnTheLastFile(t *testing.T) {
	out := captureStderr(t)
	cfgPath, cfg := siteDaemon(t)
	_, stop := startDaemonOn(t, cfgPath, out)
	waitForRecord(t, cfg, func(l lastRun) bool { return l.Inventory.InForce != "" })
	stop()

	svc := moveToService(t, cfgPath)
	_, key, _ := coldRig(t)
	mustPersist(t, svc.StateDir, sealedDoc(t, key, 7, 2))
	for n := 1; n <= 2; n++ {
		_, stop = startDaemonOn(t, cfgPath, out)
		if got := strings.Count(out.String(), "so this start goes on with its 5 devices"); got != n {
			t.Fatalf("start %d: said %d times: %s", n, got, out.String())
		}
		stop()
		if l, err := readLastRun(cfg); err != nil || l.Inventory.InForce == "" {
			t.Fatalf("start %d: the file is forgotten: %+v %v", n, l, err)
		}
	}
	if strings.Contains(out.String(), "bundle 7") {
		t.Fatalf("the older copy was used: %s", out.String())
	}
}

// liveOf is the policy and inventory_file of cfg, in force.
func liveOf(t *testing.T, cfg config.Config) *policy.Live {
	t.Helper()
	inv, _, err := fencedInventory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Inventory = inv
	pol, err := loadPolicy(cfg, "the test's inventory")
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewLive(pol)
}

// What the next start compares the service's first inventory with, for port49d and the broker.
func TestWhatAMoveComparesWith(t *testing.T) {
	five := siteFile(atSite("room", 1, 5)...)
	for name, c := range map[string]struct {
		then func(cfg config.Config)
		ok   bool
		err  string
	}{
		"the last file": {func(config.Config) {}, true, ""},
		// A first installation: nothing to compare with, and nothing to say.
		"no last run": {func(cfg config.Config) { os.Remove(lastRunPath(cfg)) }, false, ""},
		"the last run used the service": {func(cfg config.Config) {
			r := &reloader{cfg: cfg, proc: procOf(cfg), live: liveOf(t, cfg), lastRun: &lastRunKeeper{cfg: cfg}}
			r.cfg.InventoryService = &config.InventoryServiceConfig{}
			r.keepLastRun()
		}, false, ""},
		"the copy is gone":    {func(cfg config.Config) { os.Remove(lastInventoryPath(cfg)) }, false, "no such file"},
		"the copy is another": {func(cfg config.Config) { writePolicyFile(t, lastInventoryPath(cfg), five+"# edited\n") }, false, "not the one"},
		"the policy has no key for it": {func(cfg config.Config) {
			writePolicyFile(t, cfg.Policy.File, strings.ReplaceAll(sitePolicy, "site: room", "site: hq"))
		}, false, "admits none"},
	} {
		for _, role := range []config.Role{config.RoleDaemon, config.RoleBroker} {
			t.Run(fmt.Sprintf("%s role %v", name, role), func(t *testing.T) {
				_, cfg := siteDaemon(t)
				cfg.Role, cfg.Broker.StateDir = role, filepath.Join(safeDir(t), "state")
				if err := os.Mkdir(cfg.Broker.StateDir, 0o700); err != nil {
					t.Fatal(err)
				}
				v := engine.HashOf([]byte(five))
				r := &reloader{cfg: cfg, proc: procOf(cfg), live: liveOf(t, cfg), inventory: v,
					lastRun: &lastRunKeeper{cfg: cfg, inventoryRaw: []byte(five), inventoryVersion: v}}
				r.keepLastRun()
				if _, err := os.Stat(lastPolicyPath(cfg)); (err == nil) == (role == config.RoleBroker) {
					t.Errorf("the policy's copy: %v", err)
				}
				c.then(cfg)
				f, ok, err := lastFile(cfg)
				if ok != c.ok || (err != nil) != (c.err != "") || err != nil && !strings.Contains(err.Error(), c.err) {
					t.Fatalf("%v %v", ok, err)
				}
				if ok && len(f.inv.Devices) != 5 {
					t.Fatalf("%+v", f.inv)
				}
				cfg.InventoryService = &config.InventoryServiceConfig{URL: "https://inv.test:8443"}
				out := captureStderr(t)
				sayMoved(cfg, f, ok, err)
				if quiet := !ok && err == nil; quiet != (out.String() == "") {
					t.Fatalf("said %q", out.String())
				}
			})
		}
	}
}
