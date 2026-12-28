//go:build linux

package port49d

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/engine"
)

// siteDaemon is the config of a port49d with five devices at room and a trial broker.
func siteDaemon(t *testing.T) (cfgPath string, cfg config.Config) {
	t.Helper()
	t.Setenv("PORT49_KEY_CORE", "run-test-secret-of-core")
	cfgPath = writeRunConfigWith(t, brokerConfig(t, sitePolicy).Broker, siteFile(atSite("room", 1, 5)...), "")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	return cfgPath, cfg
}

const (
	usesLastRun = "this start uses the one from the last run"
	takesOnDisk = "although port49d refused it before"
)

// At 14:00 port49d refuses a policy. At 03:00 its host restarts, and the file is still there.
func TestARestartDoesNotTakeThePolicyThatPort49dRefused(t *testing.T) {
	out := captureStderr(t)
	cfgPath, cfg := siteDaemon(t)
	_, stop := startDaemonOn(t, cfgPath, out)
	writePolicyFile(t, cfg.Policy.File, roomToCore())
	waitForCount(t, out, "After a restart, port49d goes on with the policy it uses now", 1)
	waitForRecord(t, cfg, func(l lastRun) bool { return l.Policy.Refused != nil })
	stop()

	_, stop = startDaemonOn(t, cfgPath, out)
	inOrder(t, out.String(), "port49d: policy: "+usesLastRun+" ("+engine.HashOf([]byte(sitePolicy))+") and not broker.policy_file "+
		cfg.Policy.File+" ("+engine.HashOf([]byte(roomToCore()))+")", "takes it without a restart",
		"The reason then: ", "gives 5 devices another TACACS+ key", "under acknowledge:")
	waitMetric(t, out, "port49_policy_file_refused 1")
	waitMetric(t, out, "port49_connection_changes_unconfirmed 0")

	// The corrected file goes in without a restart, and the next start has nothing to say.
	writePolicyFile(t, cfg.Policy.File, roomToCore(moveEntry(5, "planned")))
	waitForCount(t, out, "policy reloaded (file changed)", 1)
	waitForRecord(t, cfg, func(l lastRun) bool { return l.Policy.Refused == nil })
	waitMetric(t, out, "port49_policy_file_refused 0")
	stop()
	if s := chooseStart(cfg, nil); s.policy != nil || s.tookRefused || len(s.lines) != 0 {
		t.Fatalf("%+v", s)
	}
}

// waitForRecord waits until port49d's record on disk is as ok wants it.
func waitForRecord(t *testing.T, cfg config.Config, ok func(lastRun) bool) {
	t.Helper()
	var l lastRun
	for range 500 {
		if l, _ = readLastRun(cfg); ok(l) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("the record never came: %+v", l)
}

// refusedAtLastRun writes what a port49d on sitePolicy leaves behind that refused the files on disk now: policy, and the inventory too
// if inventory is not empty.
func refusedAtLastRun(t *testing.T, cfg config.Config, policy, inventory string) {
	t.Helper()
	before, err := os.ReadFile(cfg.InventoryFile)
	if err != nil {
		t.Fatal(err)
	}
	l := lastRun{Version: lastRunVersion, Policy: keptFile{InForce: engine.HashOf([]byte(sitePolicy)),
		Refused: &refusedFile{Version: engine.HashOf([]byte(policy)), Why: "because"}},
		Inventory: keptFile{InForce: engine.HashOf(before)}}
	writePolicyFile(t, cfg.Policy.File, policy)
	if inventory != "" {
		l.Inventory.Refused = &refusedFile{Version: engine.HashOf([]byte(inventory)), Why: "because"}
		writePolicyFile(t, cfg.InventoryFile, inventory)
	}
	raw, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string][]byte{lastRunPath(cfg): raw, lastPolicyPath(cfg): []byte(sitePolicy), lastInventoryPath(cfg): before} {
		if err := writeOwnerOnlyAs("", path, body); err != nil {
			t.Fatal(err)
		}
	}
}

// Only exactly the refused file is passed over, and a start always has something to start from.
func TestWhatAStartTakes(t *testing.T) {
	core := siteFile(atSite("core", 1, 5)...)
	broken := "scopes: [\n"
	for name, c := range map[string]struct {
		policy, inventory string
		then              func(t *testing.T, cfg config.Config)
		policyKept        bool
		inventoryKept     bool
		took              bool
		says              string
	}{
		"a refused policy":            {roomToCore(), "", nil, true, false, false, usesLastRun},
		"a policy that doesn't parse": {broken, "", nil, true, false, false, usesLastRun},
		"a refused inventory too":     {roomToCore(), core, nil, true, true, false, "inventory: " + usesLastRun},
		"one byte more": {roomToCore(), "", func(t *testing.T, cfg config.Config) {
			writePolicyFile(t, cfg.Policy.File, roomToCore()+"\n")
		}, false, false, false, ""},
		"the copy is gone": {roomToCore(), "", func(t *testing.T, cfg config.Config) { os.Remove(lastPolicyPath(cfg)) },
			false, false, true, takesOnDisk},
		"the copy is another one": {roomToCore(), "", func(t *testing.T, cfg config.Config) {
			writePolicyFile(t, lastPolicyPath(cfg), sitePolicy+"# edited\n")
		}, false, false, true, "is not the one that was last in force"},
		"others can write the copy": {roomToCore(), "", func(t *testing.T, cfg config.Config) { os.Chmod(lastPolicyPath(cfg), 0o666) },
			false, false, true, "others can write it"},
		"the copy's key is gone": {roomToCore(), "", func(t *testing.T, cfg config.Config) { os.Unsetenv("PORT49_KEY_RUN") },
			false, false, true, takesOnDisk},
		"the inventory's copy is gone": {roomToCore(), core, func(t *testing.T, cfg config.Config) { os.Remove(lastInventoryPath(cfg)) },
			false, false, true, "inventory: this start takes"},
		"the record is gone": {roomToCore(), "", func(t *testing.T, cfg config.Config) { os.Remove(lastRunPath(cfg)) }, false, false, false, ""},
		"the record is damaged": {roomToCore(), "", func(t *testing.T, cfg config.Config) { writePolicyFile(t, lastRunPath(cfg), "{") },
			false, false, false, "can't read its record"},
	} {
		t.Run(name, func(t *testing.T) {
			_, cfg := siteDaemon(t)
			refusedAtLastRun(t, cfg, c.policy, c.inventory)
			if c.then != nil {
				c.then(t, cfg)
			}
			s := chooseStart(cfg, nil)
			said := strings.Join(s.lines, "\n")
			if (s.policy != nil) != c.policyKept || (s.inventory != nil) != c.inventoryKept || s.tookRefused != c.took {
				t.Fatalf("policy kept %t, inventory kept %t, took a refused file %t: %s", s.policy != nil, s.inventory != nil, s.tookRefused, said)
			}
			if c.says == "" && said != "" || !strings.Contains(said, c.says) {
				t.Fatalf("said %q, want %q", said, c.says)
			}
		})
	}
}

// What can't be saved must not bring an old policy back later, so the record goes.
func TestARecordThatCannotBeWrittenIsTakenAway(t *testing.T) {
	rig := splitRig(t, sitePolicy, 5)
	rig.r.cfg.Accounting.SpoolPath = filepath.Join(safeDir(t), "acct.jsonl")
	rig.r.lastRun = &lastRunKeeper{cfg: rig.r.cfg}
	rig.with(rig.r.keepLastRun)
	for _, path := range []string{lastRunPath(rig.r.cfg), lastPolicyPath(rig.r.cfg)} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v, %v", path, fi, err)
		}
	}
	// The copy's place is taken by a directory.
	if err := os.Remove(lastPolicyPath(rig.r.cfg)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lastPolicyPath(rig.r.cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	rig.write(t, keyEdit)
	rig.pollTwice()
	rig.pollTwice()
	if _, err := os.Stat(lastRunPath(rig.r.cfg)); err == nil {
		t.Fatal("the old record is still there")
	}
	if n := strings.Count(rig.out.String(), "can't save the policy and the inventory"); n != 1 {
		t.Fatalf("said %d times: %s", n, rig.out.String())
	}
	// Refused now, the line tells the truth about a restart.
	rig.write(t, roomToCore())
	rig.pollTwice()
	if strings.Contains(rig.out.String(), "After a restart, port49d goes on") || !strings.Contains(rig.out.String(), "a restart of port49d would load it") {
		t.Fatalf("%s", rig.out.String())
	}
	if err := os.Remove(lastPolicyPath(rig.r.cfg)); err != nil {
		t.Fatal(err)
	}
	rig.pollTwice()
	if l, err := readLastRun(rig.r.cfg); err != nil || l.Policy.InForce != engine.HashOf([]byte(keyEdit)) || l.Policy.Refused == nil {
		t.Fatalf("not saved once it could be: %+v, %v", l, err)
	}
}

// With inventory.service the policy's copy is judged with the inventories that the start can take, and no inventory is kept.
func TestAStartWithTheServiceKeepsThePolicyToo(t *testing.T) {
	_, cfg := siteDaemon(t)
	refusedAtLastRun(t, cfg, roomToCore(), "")
	cfg.InventoryService = &config.InventoryServiceConfig{}
	fits, strange := atSite("room", 1, 5), atSite("nowhere", 1, 5)
	if s := chooseStart(cfg, []admission.Inventory{{Devices: strange}, {Devices: fits}}); s.policy == nil || s.tookRefused {
		t.Errorf("one of them fits: %+v", s)
	}
	if s := chooseStart(cfg, []admission.Inventory{{Devices: strange}}); s.policy != nil || !s.tookRefused {
		t.Errorf("none fits: %+v", s)
	}
}
