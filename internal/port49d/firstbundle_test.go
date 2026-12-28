//go:build linux

package port49d

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/bundle"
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
		proc, file, goesOn := procOf(rig.r.cfg), "port49d.yaml", "Logins go on as before"
		if role == config.RoleBroker {
			file, goesOn = "port49-broker.yaml", "It goes on issuing tokens for them"
		}
		rig.receive(rig.doc(t, 1, sitePolicy, 0, atSite("room", 1, 16)...))
		out := rig.out.String()
		if n := len(rig.b.Policy.Load().Devices()); n != 20 || !rig.r.onFile {
			t.Fatalf("%s: %d devices: %s", proc, n, out)
		}
		if testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 {
			t.Errorf("%s: no alert", proc)
		}
		inOrder(t, out, proc+" doesn't take the first inventory from port49-inventory", goesOn, "stolen device",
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
	inOrder(t, out, "doesn't take the first inventory", "gives 5 devices another TACACS+ key", "correct them in your source of truth",
		"set inventory.approve_changes: ", "send SIGHUP", "their logins fail until they match")
	rig.sighupWith(t, "approve_changes: "+rig.idSaid(t))
	if rig.keyOf("sw1") != "core" || rig.r.onFile {
		t.Fatalf("not allowed by its ID: %s", rig.out.String())
	}
	rig.receive(rig.doc(t, 2, sitePolicy, 0, atSite("room", 1, 20)...))
	if rig.keyOf("sw1") != "k" {
		t.Fatalf("port49d counts what the service counted: %s", rig.out.String())
	}
}

// The broker sends the address with the token, and `port49 ssh` connects there. One ID fits both processes.
func TestTheFirstInventoryFromTheServiceIsHeldToTheLimitOnAddressesInBoth(t *testing.T) {
	devices := atSite("room", 1, 20)
	for i := range 10 {
		devices[i].Addresses = []netip.Addr{netip.AddrFrom4([4]byte{10, 0, 7, byte(i + 1)})}
	}
	ids := map[string]bool{}
	for _, role := range []config.Role{config.RoleDaemon, config.RoleBroker} {
		rig := movedRig(t, role)
		proc := procOf(rig.r.cfg)
		first := func() string {
			d, _ := rig.b.Policy.Load().Admitted("sw1")
			return d.Device.Addresses[0].String()
		}
		rig.receive(rig.doc(t, 1, sitePolicy, 0, devices...))
		out := rig.out.String()
		if first() != "10.0.0.1" || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 {
			t.Fatalf("%s took ten other addresses: %s", proc, out)
		}
		inOrder(t, out, "doesn't take the first inventory", "gives 10 devices another TACACS+ key, transport or address",
			"set inventory.approve_changes: ", " in "+proc+".yaml and send SIGHUP")
		id := rig.idSaid(t)
		ids[id] = true
		rig.sighupWith(t, "approve_changes: "+id)
		if first() != "10.0.7.1" || !strings.Contains(rig.out.String(), "inventory.approve_changes "+id+" lets this change through") {
			t.Fatalf("%s: not allowed by its ID: %s", proc, rig.out.String())
		}
		// From then on the service counts, and the broker doesn't.
		rig.receive(rig.doc(t, 2, sitePolicy, 0, atSite("room", 1, 20)...))
		if first() != "10.0.0.1" {
			t.Fatalf("%s counts what the service counted: %s", proc, rig.out.String())
		}
	}
	if len(ids) != 1 {
		t.Errorf("the IDs differ: %v", ids)
	}
}

// Left from an earlier time with the service, it would make the next start distrust a service that is in order.
func TestTheFirstInventoryForgetsThatTheSequenceOnceWentBack(t *testing.T) {
	rig := movedRig(t, config.RoleDaemon)
	dir := rig.r.cfg.InventoryService.StateDir
	if err := writeWentBack(dir, 7); err != nil {
		t.Fatal(err)
	}
	rig.receive(rig.doc(t, 1, sitePolicy, 0, atSite("room", 1, 20)...))
	if seq, err := readWentBack(dir, 1); rig.r.onFile || seq != 0 || err != nil {
		t.Fatalf("%d %v: %s", seq, err, rig.out.String())
	}
}

func TestAFirstInventoryWithTheSameDevicesIsTakenAndSaid(t *testing.T) {
	rig := movedRig(t, config.RoleDaemon)
	rig.receive(rig.doc(t, 1, sitePolicy, 0, atSite("room", 1, 20)...))
	if rig.r.onFile || rig.r.seq != 1 || !strings.Contains(rig.out.String(), "port49-inventory has the same devices as the inventory_file") {
		t.Fatalf("%s", rig.out.String())
	}
}

// Otherwise the move would be a way around the ticket: remove a device with it, and add it under another name afterwards.
func TestTheFirstInventoryRemembersRemovedDevicesAndFreedAddresses(t *testing.T) {
	for _, role := range []config.Role{config.RoleDaemon, config.RoleBroker} {
		rig := movedRig(t, role)
		proc := procOf(rig.r.cfg)
		rig.r.baseline = filepath.Join(safeDir(t), "baseline.json")
		// One that was removed while the file was still in use.
		rig.r.removed = []bundle.RemovedDevice{{BaselineDevice: bundle.BaselineDevice{Name: "earlier"}, At: rig.now}}
		devices := atSite("room", 1, 19)
		devices[0].Addresses = []netip.Addr{netip.MustParseAddr("10.0.7.1")}
		rig.receive(rig.doc(t, 1, sitePolicy, 0, devices...))
		if rig.r.onFile {
			t.Fatalf("%s still uses the old file: %s", proc, rig.out.String())
		}
		kept, ok, err := readBaseline(rig.r.baseline)
		if err != nil || !ok {
			t.Fatalf("%s kept no baseline: %v", proc, err)
		}
		var removed, freed []string
		for _, d := range kept.Removed {
			removed = append(removed, d.Name)
		}
		for _, f := range kept.Freed {
			freed = append(freed, f.Device+" "+f.Address.String())
		}
		slices.Sort(removed)
		slices.Sort(freed)
		if !slices.Equal(removed, []string{"earlier", "sw20"}) || !slices.Equal(freed, []string{"sw1 10.0.0.1", "sw20 10.0.0.20"}) {
			t.Fatalf("%s kept removed %v, freed %v", proc, removed, freed)
		}
		renamed := atSite("room", 20, 20)[0]
		renamed.Name = "other"
		rig.receive(rig.doc(t, 2, sitePolicy, 0, append(devices, renamed)...))
		if n := testutil.ToFloat64(rig.m.InventoryChanges.WithLabelValues("address_reused")); n != 1 {
			t.Errorf("%s: %v tickets for a new name at sw20's old address: %s", proc, n, rig.out.String())
		}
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
	touch := func(path string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		then func(cfg config.Config)
		ok   bool
		err  string
	}{
		"the last file": {func(config.Config) {}, true, ""},
		// A first installation: nothing to compare with, and nothing to say.
		"no last run": {func(cfg config.Config) { os.Remove(lastRunPath(cfg)) }, false, ""},
		// A full disk: keepLastRun removes a record that it can't write.
		"no record of the last run": {func(cfg config.Config) { os.Remove(lastRunPath(cfg)); touch(baselinePath(cfg)) }, false, "no record of it"},
		"no record but a copy from the service": {func(cfg config.Config) {
			os.Remove(lastRunPath(cfg))
			touch(baselinePath(cfg))
			touch(filepath.Join(cfg.InventoryService.StateDir, persistedName))
		}, false, ""},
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
				cfg.InventoryService = &config.InventoryServiceConfig{URL: "https://inv.test:8443", StateDir: filepath.Join(safeDir(t), "inventory")}
				c.then(cfg)
				f, ok, err := lastFile(cfg)
				if ok != c.ok || (err != nil) != (c.err != "") || err != nil && !strings.Contains(err.Error(), c.err) {
					t.Fatalf("%v %v", ok, err)
				}
				if ok && len(f.inv.Devices) != 5 {
					t.Fatalf("%+v", f.inv)
				}
				out := captureStderr(t)
				m := testMetrics()
				sayMoved(cfg, f, ok, err, m)
				if got := testutil.ToFloat64(m.StartTookUncheckedInventory); (got == 1) != (err != nil) {
					t.Errorf("port49_start_took_unchecked_inventory is %v", got)
				}
				if quiet := !ok && err == nil; quiet != (out.String() == "") {
					t.Fatalf("said %q", out.String())
				}
			})
		}
	}
}
