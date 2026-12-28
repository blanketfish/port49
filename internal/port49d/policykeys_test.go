//go:build linux

package port49d

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
)

const roomOnK = "{match: {attributes: {site: room}}, key_ref: k}"

// roomToCore is sitePolicy with room's devices on core's key, and entries under acknowledge:.
func roomToCore(entries ...string) string {
	p := strings.Replace(sitePolicy, roomOnK, "{match: {attributes: {site: room}}, key_ref: core}", 1)
	if len(entries) > 0 {
		p += "acknowledge: [" + strings.Join(entries, ", ") + "]\n"
	}
	return p
}

func moveEntry(devices int, reason string) string {
	return fmt.Sprintf("{key_from: k, key_to: core, devices: %d, reason: %s}", devices, reason)
}

// splitRig is a port49d with no broker of its own, as a fleet runs it, on n devices at room, that keeps its baseline.
func splitRig(t *testing.T, policyBody string, n int) *reloadRig {
	t.Helper()
	rig := newReloadRig(t, policyBody)
	rig.r.cfg.Broker, rig.r.pass = nil, nil
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.r.baseline = filepath.Join(safeDir(t), "baseline.json")
	rig.writeInventory(t, siteFile(atSite("room", 1, n)...))
	rig.pollTwice()
	rig.r.cfg.MaxRemovedPercent = 10
	return rig
}

// startAgain is rig's port49d started again, on the policy and inventory on disk, with the baseline it kept.
func (rig *reloadRig) startAgain(t *testing.T, policyBody, inventory string) *reloadRig {
	t.Helper()
	next := newReloadRig(t, policyBody)
	next.now = rig.now
	next.r.cfg.Broker, next.r.pass = nil, nil
	next.r.cfg.MaxRemovedPercent, next.r.cfg.MaxConnectionChanges = 100, 1000
	next.writeInventory(t, inventory)
	next.pollTwice()
	next.r.cfg.MaxRemovedPercent, next.r.cfg.MaxConnectionChanges = 10, 3
	next.r.keysBefore, next.out = nil, &syncBuffer{}
	next.r.baseline, next.r.lastPolicy = rig.r.baseline, rig.b.Policy.Load().Raw()
	next.diffAtStart()
	return next
}

func unconfirmed(rig *reloadRig) float64 {
	return testutil.ToFloat64(rig.m.UnconfirmedConnectionChanges)
}

func TestAPolicyThatGivesManyDevicesAnotherKeyIsRefused(t *testing.T) {
	rig := splitRig(t, sitePolicy, 20)
	rig.write(t, roomToCore())
	rig.pollTwice()
	rig.pollTwice()
	out := rig.out.String()
	if rig.keyOf("sw1") != "k" || testutil.ToFloat64(rig.m.PolicyFileRefused) != 1 {
		t.Fatalf("20 devices got another key: %s", out)
	}
	if n := strings.Count(out, "The new one gives"); n != 1 {
		t.Fatalf("said %d times: %s", n, out)
	}
	inOrder(t, out, "refused; still serving", "Logins go on with the previous policy", "gives 20 devices another TACACS+ key, more than inventory.max_connection_changes (3): "+
		"k → core (sw1, sw10, sw11, sw12, sw13 and 15 more)", "ends anyway once port49-broker has loaded it, but for a session that is open on Junos only at logout. ", "undo the edit of key_groups",
		"itself an undo",
		`add {key_from: k, key_to: core, devices: 20, reason: "..."} under acknowledge: in the same edit`, "a restart of port49d")
	if strings.Contains(out, "quarantines") {
		t.Fatalf("no device is quarantined: %s", out)
	}

	// The same edit with the entry goes through, and the line says how long the way back is open.
	rig.write(t, roomToCore(moveEntry(20, "planned")))
	rig.pollTwice()
	if rig.keyOf("sw1") != "core" || testutil.ToFloat64(rig.m.PolicyFileRefused) != 0 {
		t.Fatalf("the entry did not let it through: %s", rig.out.String())
	}
	inOrder(t, rig.out.String(), "policy reloaded", "20 devices have another TACACS+ key now", "key k → core: 20 devices", "for 24 hours")
}

func TestAnEntryThatDoesNotFitIsNamed(t *testing.T) {
	for name, c := range map[string]struct{ before, after, want string }{
		"too few devices": {sitePolicy, roomToCore(moveEntry(19, "planned")), "covers 19 devices, and this moves 20. If that is meant, raise its devices to 20;"},
		"one merge too early": {sitePolicy + "acknowledge: [" + moveEntry(20, "planned") + "]\n", roomToCore(moveEntry(20, "planned")),
			"already in the policy before this edit, so it doesn't count"},
	} {
		rig := splitRig(t, c.before, 20)
		rig.write(t, c.after)
		rig.pollTwice()
		if rig.keyOf("sw1") != "k" || !strings.Contains(rig.out.String(), c.want) {
			t.Errorf("%s: %s", name, rig.out.String())
		}
	}
}

// In a trial, port49d's own broker has the same policy, so nothing that the policy takes away ends by itself.
func TestATrialsRefusalSaysThatAccessWaitsToo(t *testing.T) {
	rig := newReloadRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100
	rig.writeInventory(t, siteFile(atSite("room", 1, 20)...))
	rig.pollTwice()
	rig.write(t, roomToCore())
	rig.pollTwice()
	inOrder(t, rig.out.String(), "takes away waits too", "`port49 revoke --principal`")
	if strings.Contains(rig.out.String(), "port49-broker") {
		t.Fatalf("a trial has no port49-broker: %s", rig.out.String())
	}
}

// The broker leaves the sessions on a device that the policy quarantines as they are, so the line names the device.
func TestTheRefusalNamesTheDevicesThatThePolicyQuarantines(t *testing.T) {
	lower := strings.NewReplacer("scopes: [", "scopes: [{name: one, match: {name: sw3}}, ",
		"grants: [", "grants: [{subject: s, scope: one, roles: [r], max_privilege: readonly}, ").Replace(roomToCore())
	rig := splitRig(t, sitePolicy, 20)
	rig.write(t, lower)
	rig.pollTwice()
	inOrder(t, rig.out.String(), "The new one gives 20 devices another TACACS+ key", "ends anyway once port49-broker has loaded it", "The "+
		"devices that it quarantines are an exception", "also quarantines 1 device (sw3)", "keep their old rights: end them with `port49 revoke --principal`")
}

func TestTheOldKeyComesBackWithoutLeaveForADay(t *testing.T) {
	for name, c := range map[string]struct {
		after   time.Duration
		restart bool
		back    bool
	}{
		"after an hour":                {time.Hour, false, true},
		"after an hour and a restart":  {time.Hour, true, true},
		"after 25 hours":               {25 * time.Hour, false, false},
		"after 25 hours and a restart": {25 * time.Hour, true, false},
	} {
		rig := splitRig(t, sitePolicy, 20)
		moved := roomToCore(moveEntry(20, "planned"))
		rig.write(t, moved)
		rig.pollTwice()
		rig.now = rig.now.Add(c.after)
		if c.restart {
			rig = rig.startAgain(t, moved, siteFile(atSite("room", 1, 20)...))
		}
		rig.write(t, sitePolicy)
		rig.pollTwice()
		if back := rig.keyOf("sw1") == "k"; back != c.back {
			t.Errorf("%s: the old key is back: %t, want %t: %s", name, back, c.back, rig.out.String())
			continue
		}
		if !c.back {
			continue
		}
		if !strings.Contains(rig.out.String(), "20 devices have the TACACS+ key, transport or address from before again") {
			t.Errorf("%s: not said: %s", name, rig.out.String())
		}
		// Once undone, the same edit needs leave again.
		rig.write(t, roomToCore())
		rig.pollTwice()
		if rig.keyOf("sw1") != "k" {
			t.Errorf("%s: the undone edit went through again without leave: %s", name, rig.out.String())
		}
	}
}

// port49d was down while someone merged a wrong edit. It starts with it, says so, and takes the old policy back.
func TestAStartOnAWrongPolicyIsSaidAndUndoneWithoutLeave(t *testing.T) {
	room := siteFile(atSite("room", 1, 20)...)
	rig := splitRig(t, sitePolicy, 20).startAgain(t, roomToCore(), room)
	if rig.keyOf("sw1") != "core" || unconfirmed(rig) != 20 {
		t.Fatalf("gauge %v: %s", unconfirmed(rig), rig.out.String())
	}
	inOrder(t, rig.out.String(), "keys: at a start of port49d, 20 devices got another TACACS+ key, transport or address: key k → core: 20 devices",
		"undo the edit: for 24 hours after it, port49d takes the old keys and addresses back without asking", "inventory.approve_changes: ", "send SIGHUP")
	rig.write(t, sitePolicy)
	rig.pollTwice()
	if rig.keyOf("sw1") != "k" || unconfirmed(rig) != 0 {
		t.Fatalf("gauge %v after the undo: %s", unconfirmed(rig), rig.out.String())
	}
}

func TestAStartsAlertEndsOnceSomeoneAllowsTheChange(t *testing.T) {
	room := siteFile(atSite("room", 1, 20)...)
	rig := splitRig(t, sitePolicy, 20).startAgain(t, roomToCore(), room)
	rig.sighupWith(t, "approve_changes: "+rig.idSaid(t))
	if unconfirmed(rig) != 0 {
		t.Errorf("gauge %v after the ID: %s", unconfirmed(rig), rig.out.String())
	}
	rig = splitRig(t, sitePolicy, 20).startAgain(t, roomToCore(), room)
	rig.write(t, roomToCore(moveEntry(20, "planned")))
	rig.pollTwice()
	if unconfirmed(rig) != 0 {
		t.Errorf("gauge %v after a new entry: %s", unconfirmed(rig), rig.out.String())
	}
}

// An entry counts at a start only if the policy of the last run didn't have it.
func TestAnEntryLeftBehindDoesNotSilenceALaterStart(t *testing.T) {
	room, entry := siteFile(atSite("room", 1, 20)...), moveEntry(20, "planned")
	if rig := splitRig(t, sitePolicy, 20).startAgain(t, roomToCore(entry), room); unconfirmed(rig) != 0 ||
		strings.Contains(rig.out.String(), "keys: at a start of port49d") {
		t.Errorf("a planned change was said: gauge %v: %s", unconfirmed(rig), rig.out.String())
	}
	old := sitePolicy + "acknowledge: [" + entry + "]\n"
	if rig := splitRig(t, old, 20).startAgain(t, roomToCore(entry), room); unconfirmed(rig) != 20 {
		t.Errorf("an old entry silenced the start: gauge %v: %s", unconfirmed(rig), rig.out.String())
	}
}

func TestAStartOnAWrongInventoryFileIsUndoneWithoutLeave(t *testing.T) {
	core, room := siteFile(atSite("core", 1, 20)...), siteFile(atSite("room", 1, 20)...)
	rig := splitRig(t, sitePolicy, 20).startAgain(t, sitePolicy, core)
	if rig.keyOf("sw1") != "core" || unconfirmed(rig) != 20 {
		t.Fatalf("gauge %v: %s", unconfirmed(rig), rig.out.String())
	}
	rig.writeInventory(t, room)
	rig.pollTwice()
	if rig.keyOf("sw1") != "k" || unconfirmed(rig) != 0 {
		t.Fatalf("the corrected file was refused: %s", rig.out.String())
	}
	rig.writeInventory(t, core)
	rig.pollTwice()
	if rig.keyOf("sw1") != "k" {
		t.Fatalf("the wrong file went through again: %s", rig.out.String())
	}
}

// Both files rename a site. With a wide group as a fallback, each alone would move the devices to the fallback's key.
func TestARenameInBothFilesChangesNoKey(t *testing.T) {
	groups := func(site string) string {
		return strings.Replace(sitePolicy, roomOnK, "{match: {attributes: {site: "+site+"}}, key_ref: k}, {match: {cidr: 10.0.0.0/8}, key_ref: core}", 1)
	}
	for _, first := range []string{"policy", "inventory"} {
		rig := splitRig(t, groups("room"), 20)
		write := map[string]func(){
			"policy":    func() { rig.write(t, groups("hq")) },
			"inventory": func() { rig.writeInventory(t, siteFile(atSite("hq", 1, 20)...)) },
		}
		write[first]()
		rig.pollTwice()
		if rig.keyOf("sw1") != "k" {
			t.Fatalf("%s alone went through: %s", first, rig.out.String())
		}
		for _, w := range write {
			w()
		}
		rig.pollTwice()
		rig.pollTwice()
		if d := rig.b.Policy.Load().Devices(); rig.keyOf("sw1") != "k" || d[0].Attributes["site"] != "hq" {
			t.Fatalf("%s first: the two together were refused: %s", first, rig.out.String())
		}
	}
}

// Two changes by the policy and two by the inventory are four.
func TestThePolicysAndTheInventorysChangesAreOneCount(t *testing.T) {
	rig := splitRig(t, sitePolicy, 2)
	rig.r.cfg.MaxRemovedPercent = 100
	rig.writeInventory(t, siteFile(append(atSite("room", 1, 2), atSite("core", 3, 20)...)...))
	rig.pollTwice()
	rig.write(t, roomToCore())
	moved := atSite("core", 3, 20)
	moved[0].Attributes, moved[1].Attributes = map[string]string{"site": "tmp"}, map[string]string{"site": "tmp"}
	rig.writeInventory(t, siteFile(append(atSite("room", 1, 2), moved...)...))
	rig.write(t, strings.Replace(roomToCore(), "key_groups: [", "key_groups: [{match: {attributes: {site: tmp}}, key_ref: k}, ", 1))
	rig.sighupWith(t, "max_connection_changes: 3, max_removed_percent: 100")
	if rig.keyOf("sw1") != "k" || rig.keyOf("sw3") != "core" {
		t.Fatalf("four changes went through: %s", rig.out.String())
	}
	inOrder(t, rig.out.String(), "refused together", "The new one and the new inventory together give 4 devices another TACACS+ key, transport or address, "+
		"more than inventory.max_connection_changes (3). The policy: k → core (sw1, sw2). The inventory: key core → k: 2 devices",
		"add {key_from: k, key_to: core, devices: 2,")
	if strings.Contains(rig.out.String(), "approve_changes") {
		t.Fatalf("the policy's entry is enough: %s", rig.out.String())
	}
}

// What the baseline keeps of keys is names.
func TestTheBaselineHoldsNoSecret(t *testing.T) {
	rig := splitRig(t, sitePolicy, 20)
	rig.write(t, roomToCore(moveEntry(20, "planned")))
	rig.pollTwice()
	raw, err := os.ReadFile(rig.r.baseline)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"keys_before"`, `"key_sets"`, `"key_acknowledgments"`, `"env:PORT49_KEY_CORE"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("no %s", want)
		}
	}
	for _, v := range []string{"PORT49_KEY_CORE", "PORT49_KEY_K"} {
		if s := os.Getenv(v); s != "" && strings.Contains(string(raw), s) {
			t.Errorf("%s's value is in the baseline", v)
		}
	}
	if fi, err := os.Stat(rig.r.baseline); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", fi.Mode(), err)
	}
}

// A planned change was undone, perhaps by mistake: the devices may have the new key already. The line says how to go forward, and
// the alert stays until someone does, allows the undo, or a day is over.
func TestAnUndoneChangeIsSaidAndAlerted(t *testing.T) {
	planned := roomToCore(moveEntry(20, "planned"))
	undone := func(t *testing.T, down bool) *reloadRig {
		rig := splitRig(t, sitePolicy, 20)
		rig.write(t, planned)
		rig.pollTwice()
		rig.now = rig.now.Add(5 * time.Hour)
		if down {
			rig = rig.startAgain(t, sitePolicy, siteFile(atSite("room", 1, 20)...))
		} else {
			rig.write(t, sitePolicy)
			rig.pollTwice()
		}
		if rig.keyOf("sw1") != "k" || unconfirmed(rig) != 20 {
			t.Fatalf("down %t: gauge %v: %s", down, unconfirmed(rig), rig.out.String())
		}
		inOrder(t, rig.out.String(), "policy: 20 devices have the TACACS+ key, transport or address from before again", "key core → k: 20 devices",
			"their logins fail now", "put the policy file from before this one back", `add {key_from: k, key_to: core, devices: 20, reason: "..."}`,
			"set inventory.approve_changes: ")
		return rig
	}
	rig := undone(t, true)
	rig.write(t, planned)
	rig.pollTwice()
	if rig.keyOf("sw1") != "core" || unconfirmed(rig) != 0 {
		t.Errorf("gauge %v after going forward: %s", unconfirmed(rig), rig.out.String())
	}

	rig = undone(t, false)
	rig.sighupWith(t, "approve_changes: "+rig.idSaid(t))
	if unconfirmed(rig) != 0 {
		t.Errorf("gauge %v after the ID: %s", unconfirmed(rig), rig.out.String())
	}

	// Another restart doesn't end it, a day does.
	rig = undone(t, false).startAgain(t, sitePolicy, siteFile(atSite("room", 1, 20)...))
	if unconfirmed(rig) != 20 {
		t.Errorf("gauge %v after a restart: %s", unconfirmed(rig), rig.out.String())
	}
	rig.now = rig.now.Add(25 * time.Hour)
	rig.pollTwice()
	if unconfirmed(rig) != 0 {
		t.Errorf("gauge %v a day later", unconfirmed(rig))
	}
}

// A policy edit waits together with the inventory of a restored service, which gives 50 devices a key they no longer have. The
// reader must hear of the restore first, and nothing may offer the ID before the service's own list.
func TestARestoredServicesInventoryIsRefusedInItsOwnWords(t *testing.T) {
	groups := func(tmp string) string {
		return strings.Replace(sitePolicy, "key_groups: [", "key_groups: [{match: {attributes: {site: tmp}}, key_ref: "+tmp+"}, ", 1)
	}
	for name, c := range map[string]struct {
		tmp, old int // devices that the policy moves, and that the inventory gives the old key
		says     []string
	}{
		"the inventory alone is over": {1, 50, []string{"gives 50 devices another TACACS+ key", "restored from an older copy", "`port49-inventory sync --dry-run`",
			"Only if it holds nothing", "inventory.approve_changes", "The new policy, which was tried with this inventory, also gives 1 device another TACACS+ key"}},
		"the policy alone is over": {4, 2, []string{"The new one gives 4 devices another TACACS+ key", "restored from an older copy",
			"`port49-inventory sync --dry-run` there before"}},
		"only both together are": {2, 2, []string{"together give 4 devices", "restored from an older copy", "`port49-inventory sync --dry-run` there before"}},
	} {
		rig := newServiceRig(t, groups("k"))
		rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
		rig.receive(rig.doc(t, 41, groups("k"), 0, append(atSite("core", 1, 50), atSite("tmp", 60, 59+c.tmp)...)...))
		rig.now = rig.now.Add(time.Minute)
		inv := append(append(atSite("room", 1, c.old), atSite("core", c.old+1, 50)...), atSite("tmp", 60, 59+c.tmp)...)
		doc := rig.doc(t, 41, groups("k"), 0, inv...)
		var out string
		if c.old > 3 {
			rig.write(t, groups("core"))
			rig.receive(doc)
			mark := len(rig.out.String())
			rig.with(func() { rig.r.reload(t.Context(), "SIGHUP") })
			if out = rig.out.String()[mark:]; rig.keyOf("sw1") != "core" || rig.keyOf("sw60") != "k" || !strings.Contains(out, "refused together") {
				t.Fatalf("%s: %s", name, out)
			}
		} else { // such an inventory alone is taken, so the two are judged here
			old := rig.b.Policy.Load()
			base, err := parseBundle(rig.r.cfg, []byte(groups("core")), old.Inventory())
			if err != nil {
				t.Fatal(err)
			}
			pol, err := parseBundle(rig.r.cfg, []byte(groups("core")), doc.pub.Inv)
			if err != nil {
				t.Fatal(err)
			}
			rig.r.wentBack = 41
			if _, err = rig.r.connections(old, base, pol, doc.pub); err == nil {
				t.Fatalf("%s: went through", name)
			}
			out = err.Error()
		}
		inOrder(t, out, c.says...)
		if c.old <= 3 && strings.Contains(out, "inventory.approve_changes") {
			t.Errorf("%s: offers the ID: %s", name, out)
		}
	}
}

// Without the new policy over the old inventory nobody can tell whose a change is, and the service counted only its own.
func TestChangesThatNobodyCanAssignAreCounted(t *testing.T) {
	rig := newServiceRig(t, sitePolicy)
	rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
	rig.receive(rig.doc(t, 41, sitePolicy, 0, atSite("room", 1, 50)...))
	old := rig.b.Policy.Load()
	pol, err := parseBundle(rig.r.cfg, []byte(roomToCore()), old.Inventory())
	if err != nil {
		t.Fatal(err)
	}
	doc := rig.doc(t, 42, roomToCore(), 0, atSite("room", 1, 50)...).pub
	if _, err := rig.r.connections(old, nil, pol, doc); err == nil || !strings.Contains(err.Error(), "50 devices") ||
		!strings.Contains(err.Error(), "can't tell which of the two") || strings.Contains(err.Error(), "different policies") {
		t.Fatalf("%v", err)
	}
	if _, err := rig.r.connections(old, pol, pol, doc); err == nil || !strings.Contains(err.Error(), "The new one gives 50 devices") {
		t.Fatalf("with the old inventory: %v", err)
	}
}

// While port49d is down, every device gets a new attribute in the source of truth, and someone merges a wrong key_groups edit.
func TestAStartKnowsThePolicysChangeWhateverTheInventoryChanged(t *testing.T) {
	racked := atSite("room", 1, 20)
	for i := range racked {
		racked[i].Attributes["rack"] = "r1"
	}
	var file strings.Builder
	file.WriteString("devices:\n")
	for _, d := range racked {
		fmt.Fprintf(&file, "  - {name: %s, platform: arista_eos, addresses: [%s], attributes: {site: room, rack: r1}}\n", d.Name, d.Addresses[0])
	}
	for name, c := range map[string]struct {
		policy, inventory string
		copy              bool
		uncompared        bool    // the last run's inventory_file couldn't be used
		want              float64 // with a service that counted its own
	}{
		"the policy, and rack":               {roomToCore(), file.String(), true, false, 20},
		"the policy, and rack, with no copy": {roomToCore(), file.String(), false, false, 0},
		"the inventory alone":                {sitePolicy, siteFile(atSite("core", 1, 20)...), true, false, 0},
		// The service counted nothing: this was its first inventory here.
		"the inventory alone, after a file that can't be used": {sitePolicy, siteFile(atSite("core", 1, 20)...), true, true, 20},
	} {
		rig := splitRig(t, sitePolicy, 20)
		next := rig.startAgain(t, c.policy, c.inventory)
		next.r.cfg.InventoryService, next.r.docPolicy = &config.InventoryServiceConfig{}, next.b.Policy.Load().Source
		if !c.copy {
			next.r.lastPolicy = nil
		}
		rig.with(func() { rig.r.keepBaseline(bundle.BaselineOf(rig.b.Policy.Load(), rig.now)) }) // as the last run left it
		next.r.fileUncompared = c.uncompared
		next.diffAtStart()
		if got := unconfirmed(next); got != c.want {
			t.Errorf("%s: gauge %v, want %v: %s", name, got, c.want, next.out.String())
		}
		if back := len(next.r.keysBefore["sw1"]) > 0; back != (c.want > 0 && !c.uncompared) {
			t.Errorf("%s: the way back is remembered: %t", name, back)
		}
	}
}

// Another restart repairs nothing, so the alert stays until someone undoes or allows the change.
func TestAnotherRestartDoesNotEndTheAlert(t *testing.T) {
	room := siteFile(atSite("room", 1, 20)...)
	rig := splitRig(t, sitePolicy, 20).startAgain(t, roomToCore(), room)
	for range 2 {
		rig = rig.startAgain(t, roomToCore(), room)
		if unconfirmed(rig) != 20 || !strings.Contains(rig.out.String(), "keys: at a start of port49d, 20 devices") {
			t.Fatalf("gauge %v: %s", unconfirmed(rig), rig.out.String())
		}
	}
	// An entry merged while port49d is down allows it.
	if next := rig.startAgain(t, roomToCore(moveEntry(20, "planned")), room); unconfirmed(next) != 0 {
		t.Fatalf("gauge %v after an entry: %s", unconfirmed(next), next.out.String())
	}
	rig = splitRig(t, sitePolicy, 20).startAgain(t, roomToCore(), room)
	rig.sighupWith(t, "approve_changes: "+rig.idSaid(t))
	if next := rig.startAgain(t, roomToCore(), room); unconfirmed(next) != 0 {
		t.Fatalf("gauge %v, though it was allowed before the restart: %s", unconfirmed(next), next.out.String())
	}
}

// Site room becomes hq, in the source of truth and in the policy, and the new key group has the wrong key. The service sees no
// change of a key, because the new policy gives the old records none, so port49d has to count them as the policy's.
func TestARenamedSiteWithTheWrongKeyIsThePolicys(t *testing.T) {
	renamed := func(key string, entries ...string) string {
		p := strings.Replace(sitePolicy, roomOnK, "{match: {attributes: {site: hq}}, key_ref: "+key+"}", 1)
		if len(entries) > 0 {
			p += "acknowledge: [" + strings.Join(entries, ", ") + "]\n"
		}
		return p
	}
	for name, c := range map[string]struct {
		policy string
		want   string // sw1's key and site after it
	}{
		"the wrong key":               {renamed("core"), "k room"},
		"the right key":               {renamed("k"), "k hq"},
		"another key, with the entry": {renamed("core", moveEntry(50, "planned")), "core hq"},
	} {
		rig := newServiceRig(t, sitePolicy)
		rig.r.cfg.MaxRemovedPercent = 100 // the rig starts with one other device
		rig.receive(rig.doc(t, 41, sitePolicy, 0, atSite("room", 1, 50)...))
		rig.r.cfg.MaxRemovedPercent = 10
		rig.now = rig.now.Add(time.Minute)
		rig.write(t, c.policy)
		rig.pollTwice()
		rig.receive(rig.doc(t, 42, c.policy, 0, atSite("hq", 1, 50)...))
		d, _ := rig.b.Policy.Load().Admitted("sw1")
		if got := d.KeyRef + " " + d.Device.Attributes["site"]; got != c.want {
			t.Errorf("%s: %s, want %s: %s", name, got, c.want, rig.out.String())
		}
		if c.want == "k room" {
			inOrder(t, rig.out.String(), "refused together", "gives 50 devices another TACACS+ key", "add {key_from: k, key_to: core, devices: 50,")
		}
	}

	// The same while port49d is down. The service counted its own changes, which were none.
	rig := splitRig(t, sitePolicy, 20)
	next := rig.startAgain(t, renamed("core"), siteFile(atSite("hq", 1, 20)...))
	next.r.cfg.InventoryService, next.r.docPolicy = &config.InventoryServiceConfig{}, next.b.Policy.Load().Source
	rig.with(func() { rig.r.keepBaseline(bundle.BaselineOf(rig.b.Policy.Load(), rig.now)) }) // as the last run left it
	next.diffAtStart()
	if unconfirmed(next) != 20 {
		t.Errorf("at a start: gauge %v: %s", unconfirmed(next), next.out.String())
	}
}

// Both files are undone in one reload. Each has its line, and one ID covers both.
func TestAnUndoOfBothFilesAsksForOneID(t *testing.T) {
	rig := splitRig(t, sitePolicy, 8)
	rig.r.cfg.MaxConnectionChanges = 100
	room, moved := siteFile(atSite("room", 1, 8)...), siteFile(append(atSite("core", 1, 4), atSite("room", 5, 8)...)...)
	rig.writeInventory(t, moved)
	rig.pollTwice()
	rig.write(t, roomToCore())
	rig.pollTwice()
	rig.write(t, sitePolicy)
	rig.writeInventory(t, room)
	mark := len(rig.out.String())
	rig.sighupWith(t, "max_connection_changes: 3")
	out := rig.out.String()[mark:]
	if rig.keyOf("sw1") != "k" || rig.keyOf("sw5") != "k" || unconfirmed(rig) != 8 {
		t.Fatalf("gauge %v: %s", unconfirmed(rig), out)
	}
	inOrder(t, out, "policy: 4 devices have", "add {key_from: k, key_to: core, devices: 4,", "inventory: 4 devices have", "may ask for an ID again",
		"keys: if undoing this was right, set inventory.approve_changes: ")
	if n := strings.Count(out, "set inventory.approve_changes: "); n != 1 {
		t.Fatalf("%d IDs: %s", n, out)
	}
	rig.sighupWith(t, "approve_changes: "+rig.idSaid(t))
	if unconfirmed(rig) != 0 {
		t.Fatalf("the ID did not end the alert: %s", rig.out.String())
	}
}
