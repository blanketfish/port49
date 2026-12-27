package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/hwkey/hwfake"
	"github.com/blanketfish/port49/internal/hwkeysetup"
	"github.com/blanketfish/port49/internal/pivattest"
)

// put makes a key in slot on the lab's token, with touch policy, listing the token's certificates.
func (l *hwLab) put(slot string, policy byte) {
	l.t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		l.t.Fatal(err)
	}
	c, err := l.piv.Slot(&k.PublicKey, policy)
	if err != nil {
		l.t.Fatal(err)
	}
	var certs []*x509.Certificate
	for _, o := range l.keys {
		certs, _ = o.Certificates()
		break
	}
	fk := hwfake.New(k, l.module, hwSerial)
	fk.SetCertificates(append(certs, c)...)
	// the other keys list it too, as a token lists every object
	for _, o := range l.keys {
		oc, _ := o.Certificates()
		o.SetCertificates(append(oc, c)...)
	}
	l.keys[hwkeysetup.SlotIDs[slot]] = fk
}

func (l *hwLab) empty(slot string) { delete(l.keys, hwkeysetup.SlotIDs[slot]) }

func generated(out string) []string {
	var g []string
	for _, ln := range strings.Split(out, "\n") {
		if !strings.HasPrefix(ln, "#") && strings.Contains(ln, "ykman piv keys generate") {
			g = append(g, ln)
		}
	}
	return g
}

func statusSlot(t *testing.T, args ...string) (string, hwkeysetup.Report) {
	t.Helper()
	_, out, _ := hwRun(append([]string{"status", "--json"}, args...)...)
	var r hwkeysetup.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return r.TouchKeySlot, r
}

// A YubiKey whose versions cannot be read, or are old, cannot show every key: port49 never calls a slot empty and
// prints a generate line only on the person's word.
func TestSetup9cEmptyOnAKeyThatCannotShowEverythingNeedsTheWord(t *testing.T) {
	l := newHWLab(t, pivattest.TouchAlways)
	l.empty("9c")
	code, out, _ := hwRun("setup", "--roots", l.roots())
	if strings.Contains(out, "sign-in key") {
		t.Errorf("the sign-in key is fine and is blamed:\n%s", out)
	}
	if code != 1 || len(generated(out)) != 0 || !strings.Contains(out, "cannot show every key") || strings.Contains(out, "ykman piv info") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	code, out, _ = hwRun("setup", "--roots", l.roots(), "--slot-is-empty", "9c")
	g := generated(out)
	if code != 1 || len(g) != 1 || !strings.Contains(g[0], "--touch-policy ALWAYS 9c ") || !strings.Contains(out, "You said slot 9c is empty") ||
		!strings.Contains(out, "port49 hwkey setup --roots ") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if code, _, errb := hwRun("status", "--roots", l.roots(), "--slot-is-empty", "9c"); code != 2 || !strings.Contains(errb, "--slot-is-empty is for port49 hwkey setup") {
		t.Errorf("status takes --slot-is-empty: %d %s", code, errb)
	}
}

func TestSetup9cUsableIsUsed(t *testing.T) {
	l := newHWLab(t, pivattest.TouchAlways)
	code, out, _ := hwRun("setup", "--roots", l.roots())
	if code != 0 || !strings.Contains(l.config(), "id=%02") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestSetupLeavesAnotherKeyIn9cAndUses82(t *testing.T) {
	l := newHWLab(t, pivattest.TouchCached) // 9c holds someone's key
	slot, r := statusSlot(t, "--roots", l.roots())
	if slot != "82" || r.Ready {
		t.Fatalf("slot %q ready %v", slot, r.Ready)
	}
	code, out, _ := hwRun("setup", "--roots", l.roots())
	if code != 1 || len(generated(out)) != 0 || !strings.Contains(out, "cannot show every key") ||
		!strings.Contains(out, "run port49 hwkey setup with --touch-slot 83 instead") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	// Said empty: the touch key is made in 82, never in 9c.
	_, out, _ = hwRun("setup", "--roots", l.roots(), "--slot-is-empty", "82")
	g := generated(out)
	if len(g) != 1 || !strings.Contains(g[0], " 82 port49-82.pub.pem") || strings.Contains(out, " 9c port49") {
		t.Fatalf("\n%s", out)
	}
	// Once the key is in 82, setup is ready and writes touch_key naming 82 (id 05).
	l.put("82", pivattest.TouchAlways)
	code, out, _ = hwRun("setup", "--roots", l.roots())
	if code != 0 || !strings.Contains(l.config(), "id=%05") {
		t.Fatalf("exit %d\n%s\n%s", code, out, l.config())
	}
	if slot, r = statusSlot(t, "--roots", l.roots()); slot != "82" || !r.Ready {
		t.Errorf("status after setup: %q %v", slot, r.Ready)
	}
}

func TestSetupMovesPast82WhenItIsUsedToo(t *testing.T) {
	l := newHWLab(t, pivattest.TouchCached)
	l.put("82", pivattest.TouchNever)
	slot, _ := statusSlot(t, "--roots", l.roots())
	_, out, _ := hwRun("setup", "--roots", l.roots(), "--slot-is-empty", "83")
	g := generated(out)
	if slot != "83" || len(g) != 1 || !strings.Contains(g[0], " 83 port49-83.pub.pem") {
		t.Fatalf("slot %s\n%s", slot, out)
	}
}

func TestSetupWithEverySlotUsedSaysSoAndGeneratesNothing(t *testing.T) {
	l := newHWLab(t, pivattest.TouchCached)
	l.versions([2]int{5, 43}, [2]int{2, 72})
	for _, s := range hwkeysetup.RetiredSlots {
		l.put(s, pivattest.TouchCached)
	}
	code, out, _ := hwRun("setup", "--roots", l.roots())
	if code != 1 || len(generated(out)) != 0 || !strings.Contains(out, "Every slot") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	// Even if the person says they are empty: a key is listed in each.
	_, out, _ = hwRun("setup", "--roots", l.roots(), "--slot-is-empty", "9c,82,83")
	if len(generated(out)) != 0 {
		t.Fatalf("\n%s", out)
	}
}

// Naming 9c or 82 fixed never loops between them: every slot is read, and only a slot that was read is offered.
func TestTwoTakenSlotsDoNotSendThePersonBackAndForth(t *testing.T) {
	l := newHWLab(t, pivattest.TouchCached)
	l.put("82", pivattest.TouchNever)
	for _, args := range [][]string{{"--touch-slot", "9c"}, {"--touch-slot", "82"}} {
		_, out, _ := hwRun(append([]string{"setup", "--roots", l.roots()}, args...)...)
		if !strings.Contains(out, "--touch-slot 83") || strings.Contains(out, "--touch-slot 82 ") && args[1] == "9c" || strings.Contains(out, "--touch-slot 9c") {
			t.Errorf("%v:\n%s", args, out)
		}
	}
}

func TestTheConfigsTouchSlotIsKept(t *testing.T) {
	l := newHWLab(t, pivattest.TouchAlways) // 9c holds a usable key too
	l.put("84", pivattest.TouchAlways)
	l.statusReady("")
	u, _ := hwkeysetup.SlotURI(l.module, l.token("YubiKey 5C", hwSerial).Label, "84")
	l.writeConfig("broker: https://b.example:8443\nissued_key: \"" + strings.Split(strings.Split(l.config(), "issued_key: \"")[1], "\"")[0] +
		"\"\ntouch_key: \"" + u + "\"\n")
	slot, r := statusSlot(t, "--roots", l.roots())
	if slot != "84" || !r.Ready {
		t.Fatalf("slot %q ready %v: %+v", slot, r.Ready, r.Checks)
	}
	// --touch-slot beats the config, and the config check then says setup will change it.
	if slot, r = statusSlot(t, "--roots", l.roots(), "--touch-slot", "9c"); slot != "9c" || r.Ready {
		t.Errorf("slot %q ready %v", slot, r.Ready)
	}
}

func TestATouchSlotThatIsNotAnOptionIsRefused(t *testing.T) {
	l := newHWLab(t, pivattest.TouchAlways)
	for _, bad := range []string{"9a", "9e", "96", "81", "x"} {
		if code, _, _ := hwRun("setup", "--roots", l.roots(), "--touch-slot", bad); code != 2 {
			t.Errorf("--touch-slot %s: exit %d", bad, code)
		}
	}
}

func TestASessionKeyThatNeedsATouchIsNeverReplaced(t *testing.T) {
	l := newHWLab(t, pivattest.TouchAlways)
	l.put("9a", pivattest.TouchAlways)
	code, out, _ := hwRun("setup", "--roots", l.roots())
	if code != 1 || len(generated(out)) != 0 || !strings.Contains(out, "needs a touch each time") ||
		!strings.Contains(out, "port49 hwkey setup --roots ") || !strings.Contains(out, "--session-slot 9e") || strings.Contains(out, "--slot-is-empty") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	l.put("9e", pivattest.TouchNever)
	_, out, _ = hwRun("setup", "--roots", l.roots())
	if len(generated(out)) != 0 || strings.Contains(out, "--session-slot 9e") {
		t.Fatalf("9e holds a key and is offered:\n%s", out)
	}
}

// versions says what firmware and libykcs11 the fake token reports.
func (l *hwLab) versions(firmware, library [2]int) {
	for i := range l.tokens {
		l.tokens[i].Firmware, l.tokens[i].Library = firmware, library
	}
}

// On a firmware and library that list every key, a slot with nothing listed is empty: the steps come at once.
func TestAnEmptySlotOnANewKeyGetsItsStepsAtOnce(t *testing.T) {
	l := newHWLab(t, pivattest.TouchAlways)
	l.empty("9c")
	l.versions([2]int{5, 43}, [2]int{2, 72}) // 5.4.3 and 2.7.2 as libykcs11 packs them
	code, out, _ := hwRun("setup", "--roots", l.roots())
	g := generated(out)
	if code != 1 || len(g) != 1 || !strings.Contains(g[0], " 9c port49-9c.pub.pem") || !strings.Contains(out, "\nykman piv keys info 9c\n") ||
		!strings.Contains(out, "port49 found slot 9c empty") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

// Versions as libykcs11 packs them (minor and patch in one number): what each means for a slot with nothing listed.
func TestWhatAVersionMeansForAnEmptyLookingSlot(t *testing.T) {
	for _, c := range []struct {
		name    string
		fw, lib [2]int
		steps   bool   // generate line at once
		words   string // else this is said
	}{
		{"firmware 5.2.7", [2]int{5, 27}, [2]int{2, 72}, false, "cannot show every key"},
		{"firmware 5.3.0, library 2.6.1", [2]int{5, 30}, [2]int{2, 61}, true, ""},
		{"firmware 5.4.3, library 2.7.2", [2]int{5, 43}, [2]int{2, 72}, true, ""},
		{"firmware 5.7.4, library 2.7.2", [2]int{5, 74}, [2]int{2, 72}, true, ""},
		{"firmware 4.3.0", [2]int{4, 30}, [2]int{2, 72}, false, "cannot show every key"},
		{"library 2.5.2 hides some keys", [2]int{5, 43}, [2]int{2, 52}, false, "ykman piv keys info 9c"},
		{"library 1.9", [2]int{5, 43}, [2]int{1, 90}, false, "ykman piv keys info 9c"},
		{"firmware unread", [2]int{}, [2]int{2, 72}, false, "cannot show every key"},
		{"library unread", [2]int{5, 43}, [2]int{}, false, "ykman piv keys info 9c"},
		{"both unread", [2]int{}, [2]int{}, false, "cannot show every key"},
	} {
		l := newHWLab(t, pivattest.TouchAlways)
		l.empty("9c")
		l.versions(c.fw, c.lib)
		code, out, _ := hwRun("setup", "--roots", l.roots())
		if got := len(generated(out)) == 1; code != 1 || got != c.steps || (!c.steps && !strings.Contains(out, c.words)) {
			t.Errorf("%s: exit %d\n%s", c.name, code, out)
		}
	}
}

// A listing that failed is not an empty slot, however new the key, and the person's word does not make it one.
func TestAFailedListingIsInUse(t *testing.T) {
	l := newHWLab(t, pivattest.TouchAlways)
	l.empty("9c")
	l.versions([2]int{5, 74}, [2]int{2, 72})
	l.failListing = true
	for _, args := range [][]string{nil, {"--slot-is-empty", "9c"}} {
		code, out, _ := hwRun(append([]string{"setup", "--roots", l.roots()}, args...)...)
		if code != 1 || len(generated(out)) != 0 || !strings.Contains(out, "could not read slot") {
			t.Fatalf("%v: exit %d\n%s", args, code, out)
		}
	}
}

// A slot that lists a key is never empty, on any version, and other keys in 9c are left alone.
func TestANewKeyStillNeverGeneratesOverAListedKey(t *testing.T) {
	l := newHWLab(t, pivattest.TouchCached)
	l.versions([2]int{5, 74}, [2]int{2, 72})
	_, out, _ := hwRun("setup", "--roots", l.roots())
	g := generated(out)
	if len(g) != 1 || !strings.Contains(g[0], " 82 port49-82.pub.pem") || strings.Contains(out, " 9c port49") {
		t.Fatalf("\n%s", out)
	}
}

// Two YubiKeys, or a token that is not one: no ykman line, and the serial is never printed.
func TestNoYkmanLineWhenItCouldActOnAnotherKey(t *testing.T) {
	l := newHWLab(t, pivattest.TouchAlways)
	l.empty("9c")
	l.versions([2]int{5, 74}, [2]int{2, 72})
	l.tokens = append(l.tokens, l.token("YubiKey 5C", "87654321"))
	l.versions([2]int{5, 74}, [2]int{2, 72})
	_, out, errb := hwRun("setup", "--roots", l.roots(), "--token", "1", "--slot-is-empty", "9c")
	if strings.Contains(out, "\nykman") || !strings.Contains(out, "Unplug all but one") || strings.Contains(out+errb, "87654321") {
		t.Errorf("\n%s%s", out, errb)
	}
	l.tokens = l.tokens[:1]
	l.tokens[0].Manufacturer = "OpenSC project"
	_, out, _ = hwRun("setup", "--roots", l.roots(), "--slot-is-empty", "9c")
	if strings.Contains(out, "\nykman") || !strings.Contains(out, "not a YubiKey") {
		t.Errorf("\n%s", out)
	}
}

// A slot that could not be read is in use: the next slot is chosen, and nothing is generated for the one in doubt.
func TestASlotThatCouldNotBeReadSendsTheKeyToTheNextSlot(t *testing.T) {
	l := newHWLab(t, pivattest.TouchAlways)
	l.empty("9c")
	l.versions([2]int{5, 74}, [2]int{2, 72})
	l.failSlots = map[byte]bool{hwkeysetup.SlotIDs["9c"]: true}
	slot, _ := statusSlot(t, "--roots", l.roots())
	_, out, _ := hwRun("setup", "--roots", l.roots(), "--slot-is-empty", "9c")
	g := generated(out)
	if slot != "82" || len(g) != 1 || !strings.Contains(g[0], " 82 port49-82.pub.pem") {
		t.Fatalf("slot %s\n%s", slot, out)
	}
}

// One session is held open for the whole run, however many slots are listed, and let go at the end.
func TestOneSessionIsHeldForTheWholeRun(t *testing.T) {
	l := newHWLab(t, pivattest.TouchCached)
	l.empty("9a")
	for _, s := range hwkeysetup.RetiredSlots[:6] {
		l.put(s, pivattest.TouchCached)
	}
	hwRun("setup", "--roots", l.roots())
	if l.held != 1 || l.released != 1 || l.opened < 10 {
		t.Errorf("held %d, released %d, opens %d", l.held, l.released, l.opened)
	}
}
