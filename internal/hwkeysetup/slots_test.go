package hwkeysetup

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/hwkey"
	"github.com/blanketfish/port49/internal/hwkey/hwfake"
	"github.com/blanketfish/port49/internal/pivattest"
)

func TestRetiredSlotsHaveIDs(t *testing.T) {
	if len(TouchSlots) != 21 || TouchSlots[0] != "9c" || TouchSlots[1] != "82" || TouchSlots[20] != "95" {
		t.Fatalf("%v", TouchSlots)
	}
	seen := map[byte]string{}
	for slot, id := range SlotIDs {
		if other, dup := seen[id]; dup {
			t.Errorf("%s and %s share id %#x", slot, other, id)
		}
		seen[id] = slot
	}
	if SlotIDs["82"] != 0x05 || SlotIDs["95"] != 0x18 {
		t.Errorf("82 is %#x, 95 is %#x", SlotIDs["82"], SlotIDs["95"])
	}
	if s, err := SlotURI(fakeModule, "t", "84"); err != nil || !strings.Contains(s, "id=%07") {
		t.Errorf("%q %v", s, err)
	}
}

// A retired slot passes the same attestation checks 9c does.
func TestARetiredTouchSlotIsReady(t *testing.T) {
	now := time.Now()
	tok := newToken(t, now, pivattest.TouchAlways, fakeSerial)
	k := tok.keys()
	k.TouchSlot = "84"
	r := Inspect(k, anchorsOf(t, tok.piv), now)
	if !r.Ready || r.TouchKeySlot != "84" {
		t.Fatalf("%+v", r)
	}
	k.Touch = nil
	r = Inspect(k, anchorsOf(t, tok.piv), now)
	if why := checkOf(t, r, CheckTouchSlot).Why; !strings.Contains(why, "slot 84") {
		t.Errorf("the reason names the wrong slot: %q", why)
	}
}

func TestASessionKeyThatNeedsATouchIsNotReady(t *testing.T) {
	now := time.Now()
	for _, policy := range []byte{pivattest.TouchAlways, pivattest.TouchCached} {
		tok := newTokenPolicies(t, now, policy, pivattest.TouchAlways)
		r := Inspect(tok.keys(), anchorsOf(t, tok.piv), now)
		c := checkOf(t, r, CheckSessionAttested)
		if r.Ready || c.OK || !strings.Contains(c.Why, "touch") {
			t.Errorf("policy %#x: %+v", policy, r.Checks)
		}
	}
}

// ---- advice ----

func gens(lines []string) (out []string) {
	for _, l := range lines {
		if strings.HasPrefix(l, "ykman piv keys generate") {
			out = append(out, l)
		}
	}
	return
}

func slotOfGen(l string) string {
	f := strings.Fields(l)
	return f[len(f)-2]
}

func missingBoth(t *testing.T) (Report, *token) {
	now := time.Now()
	tok := newToken(t, now, pivattest.TouchAlways, fakeSerial)
	k := tok.keys()
	k.Session, k.Touch = nil, nil
	return Inspect(k, anchorsOf(t, tok.piv), now), tok
}

func TestAnEmptyLookingSlotIsLookedAtFirst(t *testing.T) {
	r, _ := missingBoth(t)
	lines := Advice(r, Slots{Session: "9a", Touch: "9c"})
	if g := gens(lines); len(g) != 0 {
		t.Fatalf("a generate line over slots that may hold keys:\n%s", strings.Join(lines, "\n"))
	}
	text := strings.Join(lines, "\n")
	for _, want := range []string{"ykman piv info", "--slot-is-empty 9a,9c", "not listed"} {
		if !strings.Contains(text, want) {
			t.Errorf("never says %q:\n%s", want, text)
		}
	}
}

func TestASlotThePersonSaidIsEmptyGetsItsSteps(t *testing.T) {
	r, _ := missingBoth(t)
	lines := Advice(r, Slots{Session: "9a", Touch: "82", Said: map[string]bool{"9a": true, "82": true}})
	g := gens(lines)
	if len(g) != 2 || slotOfGen(g[0]) != "9a" || slotOfGen(g[1]) != "82" || !strings.Contains(g[1], "--touch-policy ALWAYS") {
		t.Fatalf("%q", g)
	}
	text := strings.Join(lines, "\n")
	if !strings.Contains(text, "certificates generate --subject \"CN=port49 82\" 82 port49-82.pub.pem") ||
		!strings.Contains(text, "port49 hwkey setup --touch-slot 82") {
		t.Errorf("\n%s", text)
	}
}

func TestAKeyThatIsListedIsNeverGeneratedOver(t *testing.T) {
	now := time.Now()
	// 9c holds a key made with touch cached; the person even said it is empty.
	tok := newToken(t, now, pivattest.TouchCached, fakeSerial)
	r := Inspect(tok.keys(), anchorsOf(t, tok.piv), now)
	s := Slots{Session: "9a", Touch: "9c", Holds: map[string]bool{"9a": true, "9c": true}, Said: map[string]bool{"9c": true}}
	lines := Advice(r, s)
	if len(gens(lines)) != 0 {
		t.Fatalf("\n%s", strings.Join(lines, "\n"))
	}
	text := strings.Join(lines, "\n")
	if !strings.Contains(text, "never replaces") || !strings.Contains(text, "--touch-slot 82") {
		t.Errorf("does not say what to do:\n%s", text)
	}
	// 82 is in use too: the advice moves on to 83.
	s.Holds["82"] = true
	if text := strings.Join(Advice(r, s), "\n"); !strings.Contains(text, "--touch-slot 83") || strings.Contains(text, "--touch-slot 82") {
		t.Errorf("\n%s", text)
	}
}

func TestEverySlotInUseIsSaidPlainly(t *testing.T) {
	now := time.Now()
	tok := newToken(t, now, pivattest.TouchCached, fakeSerial)
	r := Inspect(tok.keys(), anchorsOf(t, tok.piv), now)
	holds := map[string]bool{"9a": true}
	for _, s := range TouchSlots {
		holds[s] = true
	}
	lines := Advice(r, Slots{Session: "9a", Touch: "9c", Holds: holds})
	text := strings.Join(lines, "\n")
	if len(gens(lines)) != 0 || !strings.Contains(text, "Every slot") || !strings.Contains(text, "ykman piv info") {
		t.Errorf("\n%s", text)
	}
}

func TestASessionKeyThatNeedsATouchOffersTheOtherSlotOnlyIfFree(t *testing.T) {
	now := time.Now()
	tok := newTokenPolicies(t, now, pivattest.TouchAlways, pivattest.TouchAlways)
	r := Inspect(tok.keys(), anchorsOf(t, tok.piv), now)
	base := Slots{Session: "9a", Touch: "9c", Holds: map[string]bool{"9a": true, "9c": true}}
	lines := Advice(r, base)
	text := strings.Join(lines, "\n")
	if len(gens(lines)) != 0 || !strings.Contains(text, "needs a touch") || !strings.Contains(text, "--session-slot 9e") ||
		!strings.Contains(text, "ykman piv info") {
		t.Errorf("\n%s", text)
	}
	base.Holds["9e"] = true
	lines = Advice(r, base)
	if text := strings.Join(lines, "\n"); strings.Contains(text, "--session-slot 9e") || len(gens(lines)) != 0 {
		t.Errorf("9e is in use but is offered:\n%s", text)
	}
}

// Over every report and every set of facts, no generate line names a slot that holds, or may hold, a key.
func TestNoGenerateLineNamesASlotThatMayHoldAKey(t *testing.T) {
	now := time.Now()
	rng := rand.New(rand.NewPCG(1, 2))
	var reports []Report
	for _, pol := range []byte{pivattest.TouchAlways, pivattest.TouchCached, pivattest.TouchNever} {
		for _, sp := range []byte{pivattest.TouchNever, pivattest.TouchAlways} {
			tok := newTokenPolicies(t, now, sp, pol)
			for _, dropS := range []bool{false, true} {
				for _, dropT := range []bool{false, true} {
					k := tok.keys()
					if dropS {
						k.Session = nil
					}
					if dropT {
						k.Touch = nil
					}
					reports = append(reports, Inspect(k, anchorsOf(t, tok.piv), now), Inspect(k, nil, now))
				}
			}
		}
	}
	reports = append(reports, Report{}, Inspect(Keys{}, nil, now))
	all := append([]string{"9c"}, TouchSlots[1:]...)
	n := 0
	for i := 0; i < 3000; i++ {
		r := reports[rng.IntN(len(reports))]
		s := Slots{Session: []string{"9a", "9e"}[rng.IntN(2)], Touch: all[rng.IntN(len(all))], Holds: map[string]bool{}, Said: map[string]bool{},
			Empty: map[string]bool{}}
		for _, sl := range append(all, "9a", "9e") {
			s.Holds[sl] = rng.IntN(3) == 0
			s.Said[sl] = rng.IntN(2) == 0
			s.Empty[sl] = rng.IntN(2) == 0
		}
		for _, l := range gens(Advice(r, s)) {
			n++
			if sl := slotOfGen(l); s.Holds[sl] || !(s.Said[sl] || s.Empty[sl]) {
				t.Fatalf("%q for slot %s (holds %v, said %v, empty %v)", l, sl, s.Holds[sl], s.Said[sl], s.Empty[sl])
			}
		}
	}
	if n == 0 {
		t.Fatal("the property never saw a generate line")
	}
}

// ---- choosing the touch slot ----

type fakeOpen struct {
	keys   map[string]hwkey.Key
	opened []string
}

func (f *fakeOpen) open(slot string) (hwkey.Key, string) {
	f.opened = append(f.opened, slot)
	if k := f.keys[slot]; k != nil {
		return k, ""
	}
	return nil, "slot " + slot + " holds no key libykcs11 lists"
}

func TestChooseTouch(t *testing.T) {
	now := time.Now()
	good := newToken(t, now, pivattest.TouchAlways, fakeSerial)
	// Another key on the same device, made with touch policy cached.
	bk := key(t)
	bc, err := good.piv.Slot(&bk.PublicKey, pivattest.TouchCached)
	if err != nil {
		t.Fatal(err)
	}
	bad := &token{piv: good.piv, touch: hwfake.New(bk, fakeModule, fakeSerial)}
	bad.touch.SetCertificates(good.piv.Device, bc)
	a := anchorsOf(t, good.piv)
	usable := func(k hwkey.Key) bool { return TouchUsable(k, a, now) }
	cases := []struct {
		name, want, cfg string
		keys            map[string]hwkey.Key
		slot            string
		opened          int // 0: do not care
	}{
		{"nothing at all: 9c", "", "", nil, "9c", 0},
		{"9c usable", "", "", map[string]hwkey.Key{"9c": good.touch}, "9c", 1},
		{"9c holds another key, 82 free", "", "", map[string]hwkey.Key{"9c": bad.touch}, "82", 0},
		{"9c and 82 hold others", "", "", map[string]hwkey.Key{"9c": bad.touch, "82": bad.touch}, "83", 0},
		{"a touch key made earlier in 83 wins", "", "", map[string]hwkey.Key{"9c": bad.touch, "83": good.touch}, "83", 0},
		{"config names 84", "", "84", map[string]hwkey.Key{"9c": good.touch}, "84", 1},
		{"the flag beats the config", "86", "84", nil, "86", 1},
	}
	for _, c := range cases {
		f := &fakeOpen{keys: c.keys}
		holds := map[string]bool{}
		slot, _, _ := ChooseTouch(c.want, c.cfg, f.open, usable, holds)
		if slot != c.slot || (c.opened > 0 && len(f.opened) != c.opened) {
			t.Errorf("%s: %s (opened %v)", c.name, slot, f.opened)
		}
	}
	// Every slot holds a key it cannot use: 9c, with every slot marked in use.
	keys := map[string]hwkey.Key{}
	for _, s := range TouchSlots {
		keys[s] = bad.touch
	}
	holds := map[string]bool{}
	slot, k, _ := ChooseTouch("", "", (&fakeOpen{keys: keys}).open, usable, holds)
	if slot != "9c" || k == nil || len(holds) != len(TouchSlots) {
		t.Errorf("all used: %s %v %v", slot, k, holds)
	}
	for _, s := range TouchSlots {
		if !holds[s] {
			t.Errorf("%s not marked in use", s)
		}
	}
	_ = fmt.Sprint
}

// A check that did not run because a key is missing says nothing about the keys that are there.
func TestAMissingKeyDoesNotBlameTheOthers(t *testing.T) {
	r, _ := missingBoth(t)
	now := time.Now()
	tok := newToken(t, now, pivattest.TouchAlways, fakeSerial)
	k := tok.keys()
	k.Touch = nil
	r = Inspect(k, anchorsOf(t, tok.piv), now)
	text := strings.Join(Advice(r, Slots{Session: "9a", Touch: "9c", Holds: map[string]bool{"9a": true}}), "\n")
	if strings.Contains(text, "sign-in key (see above)") || strings.Contains(text, "never replaces") {
		t.Errorf("a key that is fine is blamed:\n%s", text)
	}
}

func TestListsEveryKey(t *testing.T) {
	for _, c := range []struct {
		fw, lib [2]int
		want    bool
	}{
		{[2]int{5, 3}, [2]int{2, 0}, true}, {[2]int{5, 7}, [2]int{2, 5}, true}, {[2]int{6, 0}, [2]int{3, 0}, true},
		{[2]int{5, 2}, [2]int{2, 5}, false}, {[2]int{4, 9}, [2]int{2, 5}, false}, {[2]int{5, 4}, [2]int{1, 9}, false},
		{[2]int{0, 0}, [2]int{2, 5}, false}, {[2]int{5, 4}, [2]int{0, 0}, false}, {[2]int{}, [2]int{}, false},
	} {
		if got := ListsEveryKey(c.fw, c.lib); got != c.want {
			t.Errorf("firmware %v library %v: %v", c.fw, c.lib, got)
		}
	}
}

// A slot port49 saw empty gets its steps with no word from the person, unless a key is listed in it.
func TestASlotPort49SawEmptyGetsItsStepsAtOnce(t *testing.T) {
	r, _ := missingBoth(t)
	lines := Advice(r, Slots{Session: "9a", Touch: "9c", Empty: map[string]bool{"9a": true, "9c": true}})
	if g := gens(lines); len(g) != 2 || strings.Contains(strings.Join(lines, "\n"), "ykman piv info") {
		t.Fatalf("\n%s", strings.Join(lines, "\n"))
	}
	lines = Advice(r, Slots{Session: "9a", Touch: "9c", Empty: map[string]bool{"9a": true, "9c": true}, Holds: map[string]bool{"9c": true}})
	for _, g := range gens(lines) {
		if slotOfGen(g) == "9c" {
			t.Errorf("%q", g)
		}
	}
}
