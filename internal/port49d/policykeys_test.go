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
	next.r.baseline = rig.r.baseline
	next.diffAtStart()
	return next
}

func startGauge(rig *reloadRig) float64 { return testutil.ToFloat64(rig.m.StartConnectionChanges) }

func TestAPolicyThatGivesManyDevicesAnotherKeyIsRefused(t *testing.T) {
	rig := splitRig(t, sitePolicy, 20)
	rig.write(t, roomToCore())
	rig.pollTwice()
	rig.pollTwice()
	out := rig.out.String()
	if rig.keyOf("sw1") != "k" || testutil.ToFloat64(rig.m.PolicyFileRefused) != 1 {
		t.Fatalf("20 devices got another key: %s", out)
	}
	if n := strings.Count(out, "the new policy gives"); n != 1 {
		t.Fatalf("said %d times: %s", n, out)
	}
	inOrder(t, out, "refused; still serving", "gives 20 devices another shared key, more than inventory.max_connection_changes (3): "+
		"k → core (sw1, sw10, sw11, sw12, sw13 and 15 more)", "ends anyway once port49-broker has loaded it. ", "undo the edit of key_groups",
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
	inOrder(t, rig.out.String(), "policy reloaded", "20 devices have another shared key now: key k → core: 20 devices", "for 24 hours")
}

func TestAnEntryThatDoesNotFitIsNamed(t *testing.T) {
	for name, c := range map[string]struct{ before, after, want string }{
		"too few devices": {sitePolicy, roomToCore(moveEntry(19, "planned")), "covers 19 devices, and this moves 20"},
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
	inOrder(t, rig.out.String(), "the new policy gives 20 devices another shared key", "ends anyway once port49-broker has loaded it, except on the "+
		"devices that it quarantines", "also quarantines 1 device (sw3)", "keep their old rights: end them with `port49 revoke --principal`")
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
		if !strings.Contains(rig.out.String(), "20 devices have the shared key from before again") {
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
	if rig.keyOf("sw1") != "core" || startGauge(rig) != 20 {
		t.Fatalf("gauge %v: %s", startGauge(rig), rig.out.String())
	}
	inOrder(t, rig.out.String(), "keys: since the last run, 20 devices have another shared key or transport: key k → core: 20 devices",
		"undo the edit: for 24 hours port49d takes the old keys back without asking", "inventory.allow_changes: ", "send SIGHUP")
	rig.write(t, sitePolicy)
	rig.pollTwice()
	if rig.keyOf("sw1") != "k" || startGauge(rig) != 0 {
		t.Fatalf("gauge %v after the undo: %s", startGauge(rig), rig.out.String())
	}
}

func TestAStartsAlertEndsOnceSomeoneAllowsTheChange(t *testing.T) {
	room := siteFile(atSite("room", 1, 20)...)
	rig := splitRig(t, sitePolicy, 20).startAgain(t, roomToCore(), room)
	rig.sighupWith(t, "allow_changes: "+rig.idSaid(t))
	if startGauge(rig) != 0 {
		t.Errorf("gauge %v after the ID: %s", startGauge(rig), rig.out.String())
	}
	rig = splitRig(t, sitePolicy, 20).startAgain(t, roomToCore(), room)
	rig.write(t, roomToCore(moveEntry(20, "planned")))
	rig.pollTwice()
	if startGauge(rig) != 0 {
		t.Errorf("gauge %v after a new entry: %s", startGauge(rig), rig.out.String())
	}
}

// An entry counts at a start only if the policy of the last run didn't have it.
func TestAnEntryLeftBehindDoesNotSilenceALaterStart(t *testing.T) {
	room, entry := siteFile(atSite("room", 1, 20)...), moveEntry(20, "planned")
	if rig := splitRig(t, sitePolicy, 20).startAgain(t, roomToCore(entry), room); startGauge(rig) != 0 ||
		strings.Contains(rig.out.String(), "keys: since the last run") {
		t.Errorf("a planned change was said: gauge %v: %s", startGauge(rig), rig.out.String())
	}
	old := sitePolicy + "acknowledge: [" + entry + "]\n"
	if rig := splitRig(t, old, 20).startAgain(t, roomToCore(entry), room); startGauge(rig) != 20 {
		t.Errorf("an old entry silenced the start: gauge %v: %s", startGauge(rig), rig.out.String())
	}
}

func TestAStartOnAWrongInventoryFileIsUndoneWithoutLeave(t *testing.T) {
	core, room := siteFile(atSite("core", 1, 20)...), siteFile(atSite("room", 1, 20)...)
	rig := splitRig(t, sitePolicy, 20).startAgain(t, sitePolicy, core)
	if rig.keyOf("sw1") != "core" || startGauge(rig) != 20 {
		t.Fatalf("gauge %v: %s", startGauge(rig), rig.out.String())
	}
	rig.writeInventory(t, room)
	rig.pollTwice()
	if rig.keyOf("sw1") != "k" || startGauge(rig) != 0 {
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
	inOrder(t, rig.out.String(), "refused together", "gives 2 devices another shared key", "gives 2 devices more another shared key or transport",
		"set inventory.allow_changes: ")
	rig.sighupWith(t, "allow_changes: "+rig.idSaid(t)+", max_removed_percent: 100")
	if rig.keyOf("sw1") != "core" || rig.keyOf("sw3") != "k" {
		t.Fatalf("the ID did not let the inventory's part through: %s", rig.out.String())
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

// Someone undoes a planned change while port49d is down. That start gives the old keys back, so there is nothing to say.
func TestAStartThatUndoesAChangeSaysNothing(t *testing.T) {
	rig := splitRig(t, sitePolicy, 20)
	rig.write(t, roomToCore(moveEntry(20, "planned")))
	rig.pollTwice()
	rig.now = rig.now.Add(time.Hour)
	rig = rig.startAgain(t, sitePolicy, siteFile(atSite("room", 1, 20)...))
	if rig.keyOf("sw1") != "k" || startGauge(rig) != 0 || strings.Contains(rig.out.String(), "keys: since the last run") {
		t.Fatalf("gauge %v: %s", startGauge(rig), rig.out.String())
	}
}
