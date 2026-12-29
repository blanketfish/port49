package port49d

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/inventory"
)

// sitePolicy gives each site a key of its own.
const sitePolicy = `
platform_set: 1.4.0
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
key_groups: [{match: {attributes: {site: room}}, key_ref: k}, {match: {attributes: {site: core}}, key_ref: core}]
` + runKeys + "  core:\n    current: {version: 1, secret_ref: env:PORT49_KEY_CORE}\n"

// keyEdit is sitePolicy with another grant: the same keys under another policy_sha256.
const keyEdit = sitePolicy + "# reviewed\n"

func atSite(site string, from, to int) []admission.Device {
	var out []admission.Device
	for i := from; i <= to; i++ {
		d := deviceAt(fmt.Sprintf("sw%d", i), fmt.Sprintf("10.0.0.%d", i))
		d.Attributes = map[string]string{"site": site}
		out = append(out, d)
	}
	return out
}

func siteFile(devices ...admission.Device) string {
	var b strings.Builder
	b.WriteString("devices:\n")
	for _, d := range devices {
		fmt.Fprintf(&b, "  - {name: %s, platform: arista_eos, addresses: [%s], attributes: {site: %s}}\n", d.Name, d.Addresses[0],
			d.Attributes["site"])
	}
	return b.String()
}

// sighupWith writes port49d.yaml's inventory block and sends SIGHUP.
func (rig *reloadRig) sighupWith(t *testing.T, inventory string) {
	t.Helper()
	rig.r.cfgPath = filepath.Join(t.TempDir(), "port49d.yaml")
	if err := os.WriteFile(rig.r.cfgPath, []byte("inventory: {"+inventory+"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rig.with(func() { rig.r.reload(context.Background(), "SIGHUP") })
}

func (rig *reloadRig) keyOf(device string) string {
	r, _ := rig.b.Policy.Load().Admitted(device)
	return r.KeyRef
}

var allowID = regexp.MustCompile(`inventory\.approve_changes: ([0-9a-f]{16})`)

// idSaid is the last ID that port49d printed.
func (rig *reloadRig) idSaid(t *testing.T) string {
	t.Helper()
	all := allowID.FindAllStringSubmatch(rig.out.String(), -1)
	if len(all) == 0 {
		t.Fatalf("no ID: %s", rig.out.String())
	}
	return all[len(all)-1][1]
}

func inOrder(t *testing.T, text string, parts ...string) {
	t.Helper()
	rest := text
	for _, p := range parts {
		_, after, ok := strings.Cut(rest, p)
		if !ok {
			t.Fatalf("no %q, or not in this order, in: %s", p, text)
		}
		rest = after
	}
}

func TestAFileThatChangesTheKeyOfManyDevicesIsRefusedUntilItsIDIsAllowed(t *testing.T) {
	rig := newReloadRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.writeInventory(t, siteFile(atSite("room", 1, 20)...))
	rig.pollTwice()

	// Three may change, and the removal of one goes through with them.
	rig.writeInventory(t, siteFile(append(atSite("core", 1, 3), atSite("room", 4, 19)...)...))
	rig.pollTwice()
	if rig.keyOf("sw3") != "core" || len(rig.b.Policy.Load().Devices()) != 19 {
		t.Fatalf("three changes were refused: %s", rig.out.String())
	}

	// Four don't, and then sw19, which was stolen, stays in port49: the line says that first.
	rig.writeInventory(t, siteFile(append(atSite("core", 1, 7), atSite("room", 8, 18)...)...))
	rig.pollTwice()
	rig.pollTwice()
	out := rig.out.String()
	if rig.keyOf("sw4") != "k" || len(rig.b.Policy.Load().Devices()) != 19 {
		t.Fatalf("four changes went through: %s", out)
	}
	if n := strings.Count(out, "port49d: inventory reload (inventory file changed) refused"); n != 1 {
		t.Fatalf("said %d times: %s", n, out)
	}
	inOrder(t, out, "refused; still serving", "a stolen device that you remove from it stays in port49", "gives 4 devices another "+
		"TACACS+ key, transport or address, more than inventory.max_connection_changes (3): key k → core: 4 devices (sw4, sw5, sw6, sw7)",
		"undo the edit", "`port49 inventory diff`", "set inventory.approve_changes: ", "send SIGHUP")
	if strings.Contains(out, "port49-inventory sync") {
		t.Fatalf("a file has no service to ask: %s", out)
	}
	if testutil.ToFloat64(rig.m.InventoryFileRefused) != 1 {
		t.Fatal("port49_inventory_file_refused is not 1")
	}

	// One more device since makes another list, so the ID no longer fits.
	first := rig.idSaid(t)
	rig.writeInventory(t, siteFile(append(atSite("core", 1, 8), atSite("room", 9, 18)...)...))
	rig.sighupWith(t, "approve_changes: "+first)
	if rig.keyOf("sw4") != "k" {
		t.Fatalf("an ID let another list through: %s", rig.out.String())
	}
	if out := rig.out.String(); !strings.Contains(out, "inventory.approve_changes is "+first+", which is not this list's ID") ||
		!strings.Contains(out, "is for `port49-inventory sync --approve ID`, not for this setting") {
		t.Fatalf("the wrong ID does not say where it belongs: %s", out)
	}
	second := rig.idSaid(t)
	if second == first {
		t.Fatal("another list has the same ID")
	}
	rig.sighupWith(t, "approve_changes: "+second)
	if rig.keyOf("sw8") != "core" || len(rig.b.Policy.Load().Devices()) != 18 {
		t.Fatalf("the ID did not let its list through: %s", rig.out.String())
	}
	inOrder(t, rig.out.String(), "SIGHUP: inventory.approve_changes is now "+second+" (was "+first+")", "inventory reloaded (SIGHUP)",
		"inventory: inventory.approve_changes "+second+" lets this change through: key k → core: 5 devices")
	if testutil.ToFloat64(rig.m.InventoryFileRefused) != 0 {
		t.Fatal("port49_inventory_file_refused stayed 1")
	}

	// Left in the file, the ID lets nothing else through. A day later the old key doesn't come back without leave either.
	rig.now = rig.now.Add(25 * time.Hour)
	rig.writeInventory(t, siteFile(atSite("room", 1, 18)...))
	rig.pollTwice()
	if rig.keyOf("sw1") != "core" {
		t.Fatalf("a forgotten ID let the way back through: %s", rig.out.String())
	}
	rig.sighupWith(t, "max_connection_changes: 8")
	if rig.keyOf("sw1") != "k" || !strings.Contains(rig.out.String(), "inventory.max_connection_changes is now 8 (was 3)") {
		t.Fatalf("a higher limit did not apply at SIGHUP: %s", rig.out.String())
	}
}

// The service counts its own changes, and an operator allowed this one there.
func TestTheServicesChangesAreItsOwnToCount(t *testing.T) {
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.receive(rig.doc(t, 41, sitePolicy, 0, atSite("room", 1, 20)...))
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 42, sitePolicy, 0, atSite("core", 1, 20)...))
	if rig.keyOf("sw20") != "core" {
		t.Fatalf("port49d counted what the service had allowed: %s", rig.out.String())
	}
}

// Fifty devices got a new key, with leave. Then the service's state comes back from a backup made before that. Nothing puts the
// devices back on the old key unless someone allows it.
func TestAServiceRestoredFromABackupGivesNoDeviceItsOldKey(t *testing.T) {
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	old := rig.doc(t, 40, sitePolicy, 0, atSite("room", 1, 50)...)
	rig.receive(old)
	rig.now = rig.now.Add(time.Hour)
	rig.receive(rig.doc(t, 41, sitePolicy, 0, atSite("core", 1, 50)...))
	if rig.keyOf("sw50") != "core" {
		t.Fatal(rig.out.String())
	}

	// It serves the old inventory again, as it was.
	rig.receive(old)
	if rig.keyOf("sw1") != "core" {
		t.Fatalf("the old key is back: %s", rig.out.String())
	}
	inOrder(t, rig.out.String(), "bundle 40, published ", "is not later than bundle 41 in force", "restored from an older copy",
		"`port49-inventory sync --dry-run`", "`port49-inventory sync --approve`")
	if strings.Contains(rig.out.String(), "inventory.approve_changes") {
		t.Fatalf("the line offers to give the devices their old key: %s", rig.out.String())
	}

	// Then it publishes: a new device, and the fifty held on their old key. Its sequence is the one in force, not a lower one.
	for seq := int64(41); seq <= 43; seq++ {
		rig.now = rig.now.Add(time.Minute)
		rig.receive(rig.doc(t, seq, sitePolicy, 0, append(atSite("room", 1, 50), atSite("core", 60, int(19+seq))...)...))
		if rig.keyOf("sw1") != "core" {
			t.Fatalf("bundle %d put the old key back: %s", seq, rig.out.String())
		}
	}
	_, out, _ := strings.Cut(rig.out.String(), "bundle 43) refused")
	inOrder(t, out, "still serving", "a stolen device that you remove there stays in port49", "gives 50 devices another TACACS+ key",
		"went back to or below 41", "a key or an address they no longer have", "`port49-inventory sync --dry-run`",
		"`port49-inventory sync --approve`", "Only if it holds nothing", "set inventory.approve_changes: ",
		"If they are old ones, that stops those logins")
	if testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 {
		t.Fatal("port49_inventory_bundle_refused is not 1")
	}

	// Allowed at the service, the new inventory says what port49d serves, and the service is trusted again.
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 44, sitePolicy, 0, append(atSite("core", 1, 50), atSite("core", 60, 62)...)...))
	if rig.keyOf("sw62") != "core" || rig.r.wentBack != 0 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 0 {
		t.Fatalf("the repaired inventory was refused: %s", rig.out.String())
	}
}

// A service that lost everything holds nothing, so inventory.approve_changes is the way through.
func TestAServiceThatLostEverythingIsCountedByPort49d(t *testing.T) {
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.receive(rig.doc(t, 41, sitePolicy, 0, atSite("room", 1, 20)...))
	rig.now = rig.now.Add(time.Hour)
	rig.receive(rig.doc(t, 1, sitePolicy, 0, atSite("core", 1, 20)...))
	if rig.keyOf("sw1") != "k" {
		t.Fatalf("20 changes went through: %s", rig.out.String())
	}
	rig.sighupWith(t, "approve_changes: "+rig.idSaid(t))
	if rig.keyOf("sw1") != "core" {
		t.Fatalf("the ID did not let its list through: %s", rig.out.String())
	}
}

// A service that has its state back, and says so by confirming the document in force, counts for itself again.
func TestAServiceThatConfirmsTheDocumentInForceIsTrustedAgain(t *testing.T) {
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	inForce := rig.doc(t, 41, sitePolicy, 0, atSite("room", 1, 20)...)
	rig.receive(inForce)
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 1, sitePolicy, 0, atSite("core", 1, 20)...))
	rig.receive(inForce)
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 42, sitePolicy, 0, atSite("core", 1, 20)...))
	if rig.keyOf("sw1") != "core" {
		t.Fatalf("%s", rig.out.String())
	}
}

// The service judged its inventory under another policy, so its count says nothing about port49d's keys.
func TestAServiceWithAnotherPolicyIsCountedByPort49d(t *testing.T) {
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.receive(rig.doc(t, 1, sitePolicy, 0, atSite("room", 1, 20)...))
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 2, keyEdit, 0, atSite("core", 1, 20)...))
	if rig.keyOf("sw1") != "k" {
		t.Fatalf("20 changes went through: %s", rig.out.String())
	}
	inOrder(t, rig.out.String(), "a stolen device that you remove there stays in port49", "have different policies",
		"Give both the same policy", "set inventory.approve_changes: ")
	// With the same policy here, the document held is tried again and trusted.
	rig.write(t, keyEdit)
	rig.pollTwice()
	if rig.keyOf("sw1") != "core" || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 0 {
		t.Fatalf("the same policy did not settle it: %s", rig.out.String())
	}
}

// port49-broker serves no device, so it takes what port49d refuses.
func TestTheBrokerCountsNoChangeOfAKey(t *testing.T) {
	rig := newReloadRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.r.proc = "port49-broker"
	rig.writeInventory(t, siteFile(atSite("room", 1, 20)...))
	rig.pollTwice()
	rig.writeInventory(t, siteFile(atSite("core", 1, 20)...))
	rig.pollTwice()
	if rig.keyOf("sw1") != "core" {
		t.Fatalf("refused: %s", rig.out.String())
	}
}

// With both files edited, the list is the inventory's: a policy edit that moves a key group is not on it, and has its own entry.
func TestBothFilesTogetherCountTheInventorysChangesOnly(t *testing.T) {
	const swapped = "key_groups: [{match: {attributes: {site: room}}, key_ref: core}, {match: {attributes: {site: core}}, key_ref: core}]"
	policy := strings.Replace(sitePolicy, "key_groups: [{match: {attributes: {site: room}}, key_ref: k}, {match: {attributes: {site: core}}, key_ref: core}]",
		swapped, 1) + "acknowledge: [{key_from: k, key_to: core, devices: 20, reason: planned}]\n"
	rig := newReloadRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.writeInventory(t, siteFile(atSite("room", 1, 20)...))
	rig.pollTwice()
	rig.write(t, policy)
	rig.writeInventory(t, siteFile(atSite("room", 1, 19)...))
	rig.sighupWith(t, "max_connection_changes: 0")
	if rig.keyOf("sw1") != "core" || !strings.Contains(rig.out.String(), "policy and inventory reloaded together") {
		t.Fatalf("%s", rig.out.String())
	}

	rig = newReloadRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.writeInventory(t, siteFile(atSite("room", 1, 20)...))
	rig.pollTwice()
	rig.write(t, keyEdit)
	rig.writeInventory(t, siteFile(atSite("core", 1, 20)...))
	rig.sighupWith(t, "max_connection_changes: 3")
	if rig.keyOf("sw1") != "k" || !strings.Contains(rig.out.String(), "policy and inventory reload (SIGHUP) refused together") {
		t.Fatalf("an unrelated policy edit let 20 changes through: %s", rig.out.String())
	}
	rig.sighupWith(t, "approve_changes: "+rig.idSaid(t))
	if rig.keyOf("sw1") != "core" || !strings.Contains(rig.out.String(), "lets this change through") {
		t.Fatalf("the ID did not let its list through: %s", rig.out.String())
	}
}

// At a start the mirror's copy is judged against the persisted one, as a document from the service is.
func TestAMirrorFromARestoredServiceIsNotTakenAtAStart(t *testing.T) {
	rig := newServiceRig(t, sitePolicy)
	persisted := rig.doc(t, 41, sitePolicy, 0, atSite("core", 1, 20)...)
	rig.now = rig.now.Add(time.Minute)
	for name, c := range map[string]struct {
		mirror received
		taken  bool
	}{
		"same sequence":   {rig.doc(t, 41, sitePolicy, 0, atSite("room", 1, 20)...), false},
		"later sequence":  {rig.doc(t, 42, sitePolicy, 0, atSite("room", 1, 20)...), true},
		"another policy":  {rig.doc(t, 42, keyEdit, 0, atSite("room", 1, 20)...), false},
		"nothing changed": {rig.doc(t, 1, sitePolicy, 0, atSite("core", 1, 20)...), true},
	} {
		picks := []coldPick{{p: c.mirror.pub, from: "the mirror's copy"}, {p: persisted.pub, from: "the persisted copy"}}
		for _, proc := range []config.Role{config.RoleDaemon, config.RoleBroker} {
			cfg := rig.cfg
			cfg.Role = proc
			var got coldPick
			var err error
			rig.with(func() { got, err = startCopy(cfg, picks, rig.m) })
			if err != nil {
				t.Fatal(name, err)
			}
			// The broker counts only after a restore (the sequence went back), and then as port49d does.
			if taken := got.from == "the mirror's copy"; taken != (c.taken || proc == config.RoleBroker && name != "same sequence") {
				t.Errorf("%s, %s: started from %s: %s", name, procOf(cfg), got.from, rig.out.String())
			}
			if back, _ := readWentBack(cfg.InventoryService.StateDir, 1); proc == config.RoleDaemon && (back == 41) != (name == "same sequence") {
				t.Errorf("%s: the service's next document would be judged with %d", name, back)
			}
			os.Remove(filepath.Join(cfg.InventoryService.StateDir, wentBackName))
		}
	}
}

// A restored service writes its mirror too, and by the restart its sequence may be higher again. port49d still remembers.
func TestARestartDoesNotTrustTheMirrorOfARestoredService(t *testing.T) {
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	persisted := rig.doc(t, 41, sitePolicy, 0, atSite("core", 1, 20)...)
	rig.receive(persisted)
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 41, sitePolicy, 0, atSite("room", 1, 20)...))
	rig.now = rig.now.Add(time.Minute)
	start := func(mirror received) coldPick {
		t.Helper()
		var got coldPick
		var err error
		rig.with(func() {
			got, err = startCopy(rig.cfg, []coldPick{{p: mirror.pub, from: "the mirror's copy"},
				{p: persisted.pub, from: "the persisted copy"}}, rig.m)
		})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := start(rig.doc(t, 42, sitePolicy, 0, atSite("room", 1, 20)...)); got.from != "the persisted copy" {
		t.Fatalf("the mirror put the old key back: %s", rig.out.String())
	}
	// Repaired at the service, the mirror's copy is taken, and the service is trusted again.
	got := start(rig.doc(t, 43, sitePolicy, 0, atSite("core", 1, 20)...))
	if got.from != "the mirror's copy" {
		t.Fatalf("started from %s: %s", got.from, rig.out.String())
	}
	rig.with(func() { rig.r.startDocument(got.p, got.from) })
	if back, _ := readWentBack(rig.cfg.InventoryService.StateDir, 1); back != 0 || rig.r.wentBack != 0 {
		t.Fatalf("the service is still not trusted: %d, %d", back, rig.r.wentBack)
	}
}

func TestARecordOfTheSequenceThatCannotBeReadCounts(t *testing.T) {
	dir := safeDir(t)
	if back, err := readWentBack(dir, 41); back != 0 || err != nil {
		t.Errorf("no file: %d, %v", back, err)
	}
	for _, body := range []string{"", "x", "-1", "0"} {
		if err := os.WriteFile(filepath.Join(dir, wentBackName), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if back, err := readWentBack(dir, 41); back != 41 || err == nil {
			t.Errorf("%q: %d, %v", body, back, err)
		}
	}
}

// The whole port49d starts and listens with a record it can't read, in a state_dir it can't write, and says so.
func TestPort49dStartsWithARecordOfTheSequenceItCannotRead(t *testing.T) {
	var out, log syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, &log
	b := brokerConfig(t, minimalPolicy+"key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: k}]\n").Broker
	svc, key, _ := coldRig(t)
	svc.URL = "https://127.0.0.1:1"
	mustPersist(t, svc.StateDir, sealedDocAt(t, key, 41, 2, time.Now().Add(-time.Hour)))
	if err := os.WriteFile(filepath.Join(svc.StateDir, wentBackName), []byte("?"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(svc.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(svc.StateDir, 0o700) })
	stop := runToListening(t, writeServiceRunConfig(t, b, svc, "", keyPath(t, key)), &out)
	stop()
	inOrder(t, out.String(), "port49d: inventory: state_dir "+svc.StateDir, "holds no sequence", "port49d starts and serves as usual",
		"checks changes of keys itself")
}

// A state_dir that can't be written stops nothing: port49d refuses the old keys, serves on, says what it can't save, and takes
// the repaired inventory.
func TestPort49dServesOnWhenItCannotSaveThatTheSequenceWentBack(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes past a mode")
	}
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.receive(rig.doc(t, 41, sitePolicy, 0, atSite("core", 1, 20)...))
	dir := rig.cfg.InventoryService.StateDir
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 41, sitePolicy, 0, atSite("room", 1, 20)...))
	inOrder(t, rig.out.String(), "port49d can't save that port49-inventory's sequence went back", "Mend state_dir now", "refused; still serving")
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 42, sitePolicy, 0, atSite("room", 1, 20)...))
	if rig.keyOf("sw1") != "core" {
		t.Fatalf("the old key is back: %s", rig.out.String())
	}
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 43, sitePolicy, 0, atSite("core", 1, 21)...))
	if rig.keyOf("sw21") != "core" {
		t.Fatalf("the repaired inventory was refused: %s", rig.out.String())
	}
}

// Once state_dir is mended, the next answer of the service saves what could not be saved, so a restart is safe again.
func TestAMendedStateDirGetsTheRecordOfTheSequence(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes past a mode")
	}
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.receive(rig.doc(t, 41, sitePolicy, 0, atSite("core", 1, 20)...))
	dir := rig.cfg.InventoryService.StateDir
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	rig.now = rig.now.Add(time.Minute)
	refused := rig.doc(t, 41, sitePolicy, 0, atSite("room", 1, 20)...)
	rig.receive(refused)
	rig.receive(received{etag: refused.etag, unchanged: true})
	if n := strings.Count(rig.out.String(), "Mend state_dir now"); n != 1 {
		t.Errorf("said %d times: %s", n, rig.out.String())
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	rig.receive(received{etag: refused.etag, unchanged: true})
	rig.restart(t)
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 42, sitePolicy, 0, atSite("room", 1, 20)...))
	if rig.keyOf("sw1") != "core" {
		t.Fatalf("the old key is back: %s", rig.out.String())
	}
}

// restart is port49d stopped and started on its own copy of the inventory, with what else is in state_dir.
func (rig *serviceRig) restart(t *testing.T) {
	t.Helper()
	p, err := readPersisted(rig.cfg.InventoryService.StateDir, *rig.r.verifyKeys.Load())
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	rig.r.wentBack, rig.r.docRefused, rig.r.latest = 0, "", nil
	rig.with(func() { rig.r.startDocument(p, "the persisted copy") })
}

// port49d refuses a restored service's inventory, and somebody restarts port49d. The devices keep the key they have.
func TestARestartDoesNotTrustARestoredService(t *testing.T) {
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.receive(rig.doc(t, 41, sitePolicy, 0, atSite("core", 1, 50)...))
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 41, sitePolicy, 0, atSite("room", 1, 50)...))
	if rig.keyOf("sw1") != "core" {
		t.Fatal("not refused")
	}
	rig.restart(t)
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 42, sitePolicy, 0, atSite("room", 1, 50)...))
	if rig.keyOf("sw1") != "core" {
		t.Fatalf("a restart put the old key back: %s", rig.out.String())
	}
	// Repaired at the service, it is trusted again, after another restart too.
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 43, sitePolicy, 0, atSite("core", 1, 50)...))
	rig.restart(t)
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 44, sitePolicy, 0, atSite("room", 1, 50)...))
	if rig.keyOf("sw1") != "k" {
		t.Fatalf("a repaired service is still counted: %s", rig.out.String())
	}
}

// The older inventory a restored service serves first is refused for its date, and already says that the service can't be
// trusted: the next one port49d sees may have a higher sequence.
func TestAnOlderInventoryIsRememberedThoughItIsRefusedForItsDate(t *testing.T) {
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	old := rig.doc(t, 40, sitePolicy, 0, atSite("room", 1, 50)...)
	rig.now = rig.now.Add(time.Hour)
	rig.receive(rig.doc(t, 41, sitePolicy, 0, atSite("core", 1, 50)...))
	rig.receive(old)
	rig.now = rig.now.Add(time.Minute)
	rig.receive(rig.doc(t, 42, sitePolicy, 0, atSite("room", 1, 50)...)) // 41 came and went between two polls
	if rig.keyOf("sw1") != "core" {
		t.Fatalf("the old key is back: %s", rig.out.String())
	}
}

// unread is d as the service seals it while it can't read netbox.
func (rig *serviceRig) unread(t *testing.T, d received) received {
	t.Helper()
	doc := d.pub.Doc
	doc.UnreadSources = []string{"netbox"}
	raw, err := bundle.Seal(doc, rig.key)
	if err != nil {
		t.Fatal(err)
	}
	return received{pub: &inventory.Published{Raw: raw, Doc: doc, Inv: d.pub.Inv}, raw: raw, etag: bundle.ETag(raw)}
}

// The service comes back from last night's backup while NetBox is down: a stolen device that was removed since stays out, also
// after a restart of port49d, until NetBox answers. Without a restore such an inventory is taken.
func TestARestoredServiceThatCannotReadASourceBringsNoDeviceBack(t *testing.T) {
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	step := func() { rig.now = rig.now.Add(time.Minute) }
	rig.receive(rig.unread(t, rig.doc(t, 40, keyEdit, 0, atSite("core", 1, 20)...))) // also with another policy
	if rig.keyOf("sw20") != "core" {
		t.Fatalf("refused without a restore: %s", rig.out.String())
	}
	step()
	persisted := rig.doc(t, 41, sitePolicy, 0, atSite("core", 1, 19)...) // sw20 was stolen
	rig.receive(persisted)

	for seq := int64(41); seq <= 42; seq++ {
		step()
		rig.receive(rig.unread(t, rig.doc(t, seq, sitePolicy, 0, atSite("core", 1, int(seq-20))...)))
		if _, back := rig.r.live.Load().Admitted("sw20"); back {
			t.Fatalf("bundle %d brought the stolen device back: %s", seq, rig.out.String())
		}
	}
	inOrder(t, rig.out.String(), "refused; still serving", "restored from an older copy while netbox can't be read",
		"a device that you removed since", "Logins go on", "Get netbox working again", "ends by itself")
	if testutil.ToFloat64(rig.m.InventoryBundleRefused) != 1 {
		t.Error("port49_inventory_bundle_refused is not 1")
	}

	step()
	mirror := rig.unread(t, rig.doc(t, 43, sitePolicy, 0, atSite("core", 1, 20)...))
	var got coldPick
	var err error
	rig.with(func() {
		got, err = startCopy(rig.cfg, []coldPick{{p: mirror.pub, from: "the mirror's copy"},
			{p: persisted.pub, from: "the persisted copy"}}, rig.m)
	})
	if err != nil || got.from != "the persisted copy" {
		t.Fatalf("started from %s: %v", got.from, err)
	}

	step()
	rig.receive(rig.doc(t, 44, sitePolicy, 0, atSite("core", 1, 19)...))
	if rig.r.seq != 44 || rig.r.wentBack != 0 || testutil.ToFloat64(rig.m.InventoryBundleRefused) != 0 {
		t.Fatalf("netbox answers, and the inventory is still refused: %s", rig.out.String())
	}
}
