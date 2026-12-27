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
