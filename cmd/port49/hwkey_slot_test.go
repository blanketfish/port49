package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
	certs, _ := l.keys[0x01].Certificates()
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
		if strings.HasPrefix(ln, "ykman piv keys generate") {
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

func TestSetup9cEmptyLooksFirstThenGenerates(t *testing.T) {
	l := newHWLab(t, pivattest.TouchAlways)
	l.empty("9c")
	code, out, _ := hwRun("setup", "--roots", l.roots())
	if strings.Contains(out, "sign-in key") {
		t.Errorf("the sign-in key is fine and is blamed:\n%s", out)
	}
	if code != 1 || len(generated(out)) != 0 || !strings.Contains(out, "ykman piv info") ||
		!strings.Contains(out, "port49 hwkey setup --slot-is-empty 9c") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	code, out, _ = hwRun("setup", "--roots", l.roots(), "--slot-is-empty", "9c")
	g := generated(out)
	if code != 1 || len(g) != 1 || !strings.Contains(g[0], "--touch-policy ALWAYS 9c ") {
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
	if code != 1 || len(generated(out)) != 0 || !strings.Contains(out, "--touch-slot 82 --slot-is-empty 82") {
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
	_, out, _ := hwRun("setup", "--roots", l.roots())
	if slot != "83" || len(generated(out)) != 0 || !strings.Contains(out, "--touch-slot 83 --slot-is-empty 83") {
		t.Fatalf("slot %s\n%s", slot, out)
	}
}

func TestSetupWithEverySlotUsedSaysSoAndGeneratesNothing(t *testing.T) {
	l := newHWLab(t, pivattest.TouchCached)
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
	if code != 1 || len(generated(out)) != 0 || !strings.Contains(out, "needs a touch") || !strings.Contains(out, "--session-slot 9e --slot-is-empty 9e") {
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
	l.versions([2]int{5, 4}, [2]int{2, 5})
	code, out, _ := hwRun("setup", "--roots", l.roots())
	g := generated(out)
	if code != 1 || len(g) != 1 || !strings.Contains(g[0], " 9c port49-9c.pub.pem") || strings.Contains(out, "ykman piv info") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

// Old firmware, an old library, or a version that could not be read: look first, as before.
func TestAnOldOrUnreadableVersionLooksFirst(t *testing.T) {
	for name, v := range map[string][2][2]int{
		"firmware 5.2":    {{5, 2}, {2, 5}},
		"firmware 4.3":    {{4, 3}, {2, 5}},
		"library 1.9":     {{5, 4}, {1, 9}},
		"firmware unread": {{0, 0}, {2, 5}},
		"library unread":  {{5, 4}, {0, 0}},
		"both unread":     {{0, 0}, {0, 0}},
	} {
		l := newHWLab(t, pivattest.TouchAlways)
		l.empty("9c")
		l.versions(v[0], v[1])
		code, out, _ := hwRun("setup", "--roots", l.roots())
		if code != 1 || len(generated(out)) != 0 || !strings.Contains(out, "ykman piv info") {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
	}
}

// A listing that failed is not an empty slot, however new the key.
func TestAFailedListingIsNeverEmpty(t *testing.T) {
	l := newHWLab(t, pivattest.TouchAlways)
	l.empty("9c")
	l.versions([2]int{5, 7}, [2]int{2, 5})
	l.failListing = true
	code, out, _ := hwRun("setup", "--roots", l.roots())
	if code != 1 || len(generated(out)) != 0 || !strings.Contains(out, "ykman piv info") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

// A slot that lists a key is never empty, on any version, and other keys in 9c are left alone.
func TestANewKeyStillNeverGeneratesOverAListedKey(t *testing.T) {
	l := newHWLab(t, pivattest.TouchCached)
	l.versions([2]int{5, 7}, [2]int{2, 5})
	_, out, _ := hwRun("setup", "--roots", l.roots())
	g := generated(out)
	if len(g) != 1 || !strings.Contains(g[0], " 82 port49-82.pub.pem") || strings.Contains(out, " 9c port49") {
		t.Fatalf("\n%s", out)
	}
}
