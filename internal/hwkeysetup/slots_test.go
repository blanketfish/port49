package hwkeysetup

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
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

// gens is the command lines that make a key: a line that holds a keys generate command, whether it starts one or
// follows a check in the same line.
func gens(lines []string) (out []string) {
	for _, l := range lines {
		if !strings.HasPrefix(l, "#") && strings.Contains(l, "ykman piv keys generate") {
			out = append(out, l)
		}
	}
	return
}

var genSlot = regexp.MustCompile(`ykman piv keys generate .* (\w+) port49-(\w+)\.pub\.pem`)

func slotOfGen(l string) string {
	m := genSlot.FindStringSubmatch(l)
	if m == nil || m[1] != m[2] {
		return "?" + l
	}
	return m[1]
}

func missingBoth(t *testing.T) (Report, *token) {
	now := time.Now()
	tok := newToken(t, now, pivattest.TouchAlways, fakeSerial)
	k := tok.keys()
	k.Session, k.Touch = nil, nil
	return Inspect(k, anchorsOf(t, tok.piv), now), tok
}

// nothing is the facts of a token whose listing was clean and showed nothing in the slots named.
func nothing(show Visibility, slots ...string) Slots {
	s := Slots{Session: "9a", Touch: "9c", Show: show, Holds: map[string]bool{}, Nothing: map[string]bool{},
		Doubt: map[string]bool{}}
	for _, sl := range slots {
		s.Nothing[sl], s.Holds[sl] = true, false
	}
	return s
}

func text(lines []string) string { return strings.Join(lines, "\n") }

func TestAYubiKeyThatCannotShowEveryKeyGetsNoMakeLine(t *testing.T) {
	r, _ := missingBoth(t)
	lines := Advice(r, nothing(CannotShow, "9a", "9c"))
	tx := text(lines)
	if len(gens(lines)) != 0 || strings.Contains(tx, "ykman piv") || strings.Contains(tx, "slot-is-empty") {
		t.Fatalf("a make line, or a ykman line, on a YubiKey that cannot show every key:\n%s", tx)
	}
	for _, want := range []string{"too old for port49 to see every key", "destroys it for good", "firmware 5.3 or later", "never held a smart card key", "Firmware older than 5.3"} {
		if !strings.Contains(tx, want) {
			t.Errorf("never says %q:\n%s", want, tx)
		}
	}
	for _, bad := range []string{"port49 found", "not listed"} {
		if strings.Contains(tx, bad) {
			t.Errorf("says %q on a key that cannot show every key:\n%s", bad, tx)
		}
	}
}

func TestASlotPort49SawEmptyGetsItsStepsAtOnce(t *testing.T) {
	r, _ := missingBoth(t)
	lines := Advice(r, nothing(Shows, "9a", "9c"))
	// The YubiKey is asked in its own step first, and the line that makes the key makes it only if the YubiKey says no
	// key is stored, whatever case ykman prints the slot in.
	tx := text(lines)
	if g := gens(lines); len(g) != 2 || !strings.Contains(tx, "\nykman piv keys info 9a\n") || !strings.Contains(tx, "Go on only if it says No key stored") ||
		!strings.Contains(g[0], `grep -qi "No key stored in slot 9a"; then ykman piv keys generate`) || !strings.HasPrefix(g[0], "sh -c '") ||
		!strings.Contains(tx, "If ykman --version shows an older one, stop and upgrade ykman") || !strings.Contains(tx, "does nothing once the key is made") ||
		!strings.Contains(g[0], "Nothing was made: slot 9a holds a key") {
		t.Fatalf("\n%s", tx)
	}
	if strings.Contains(tx, "no-update-chuid") {
		t.Errorf("an option only ykman 5.8.0 has:\n%s", tx)
	}
	s := nothing(Shows, "9a", "9c")
	s.Holds["9c"] = true
	for _, g := range gens(Advice(r, s)) {
		if slotOfGen(g) == "9c" {
			t.Errorf("%q", g)
		}
	}
}

func TestAKeyThatIsListedIsNeverGeneratedOver(t *testing.T) {
	now := time.Now()
	// 9c holds a key made with touch cached.
	tok := newToken(t, now, pivattest.TouchCached, fakeSerial)
	r := Inspect(tok.keys(), anchorsOf(t, tok.piv), now)
	s := Slots{Session: "9a", Touch: "9c", Show: Shows, Holds: map[string]bool{"9a": true, "9c": true, "82": false},
		Nothing: map[string]bool{"82": true}}
	lines := Advice(r, s)
	tx := text(lines)
	if len(gens(lines)) != 0 || !strings.Contains(tx, "never replaces") || !strings.Contains(tx, "port49 hwkey setup --touch-slot 82") {
		t.Fatalf("\n%s", tx)
	}
	// 82 is in use too: the advice moves on to a slot that was read, or says every slot is in use.
	s.Holds["82"] = true
	if tx := text(Advice(r, s)); strings.Contains(tx, "--touch-slot 82") || strings.Contains(tx, "--touch-slot 83") || !strings.Contains(tx, "Every slot") {
		t.Errorf("\n%s", tx)
	}
	// A slot that was never read is never offered.
	s.Holds = map[string]bool{"9a": true, "9c": true}
	if tx := text(Advice(r, s)); strings.Contains(tx, "--touch-slot 8") {
		t.Errorf("a slot that was not read is offered:\n%s", tx)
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
	lines := Advice(r, Slots{Session: "9a", Touch: "9c", Holds: holds, Show: Shows})
	if len(gens(lines)) != 0 || !strings.Contains(text(lines), "Every slot") {
		t.Errorf("\n%s", text(lines))
	}
}

func TestASessionKeyThatNeedsATouchOffersTheOtherSlotOnlyIfRead(t *testing.T) {
	now := time.Now()
	tok := newTokenPolicies(t, now, pivattest.TouchAlways, pivattest.TouchAlways)
	r := Inspect(tok.keys(), anchorsOf(t, tok.piv), now)
	base := Slots{Session: "9a", Touch: "9c", Show: Shows, Holds: map[string]bool{"9a": true, "9c": true, "9e": false}}
	lines := Advice(r, base)
	tx := text(lines)
	if len(gens(lines)) != 0 || !strings.Contains(tx, "needs a touch each time") || !strings.Contains(tx, "port49 hwkey setup --session-slot 9e") ||
		strings.Contains(tx, "--slot-is-empty") {
		t.Errorf("\n%s", tx)
	}
	for _, other := range []map[string]bool{{"9a": true, "9c": true, "9e": true}, {"9a": true, "9c": true}} {
		base.Holds = other
		lines = Advice(r, base)
		if tx := text(lines); strings.Contains(tx, "--session-slot 9e") || len(gens(lines)) != 0 {
			t.Errorf("9e is not known free but is offered:\n%s", tx)
		}
	}
}

func TestSeveralYubiKeysOrAnotherTokenGetsNoYkmanLine(t *testing.T) {
	r, _ := missingBoth(t)
	for name, mut := range map[string]func(*Slots){
		"several": func(s *Slots) { s.Several = true },
		"other":   func(s *Slots) { s.Show = NotYubiKey },
	} {
		s := nothing(Shows, "9a", "9c")
		mut(&s)
		lines := Advice(r, s)
		for _, l := range lines {
			if strings.HasPrefix(l, "ykman") {
				t.Errorf("%s: %q", name, l)
			}
		}
		if len(lines) == 0 {
			t.Errorf("%s: says nothing", name)
		}
	}
	s := nothing(Shows, "9a", "9c")
	s.Several = true
	if tx := text(Advice(r, s)); !strings.Contains(tx, "Unplug all but one") {
		t.Errorf("\n%s", tx)
	}
}

func TestTheNextCommandKeepsTheFlagsGiven(t *testing.T) {
	r, _ := missingBoth(t)
	s := nothing(Shows, "9a", "82")
	s.Touch = "82"
	s.Given = [][2]string{{"module", "/opt/my libykcs11.so"}, {"token", "2"}, {"roots", "r.pem"}}
	tx := text(Advice(r, s))
	want := "port49 hwkey setup --module '/opt/my libykcs11.so' --token 2 --roots r.pem --touch-slot 82"
	if !strings.Contains(tx, want) || strings.Contains(tx, "slot-is-empty") {
		t.Errorf("\n%s", tx)
	}
}

// A missing key does not blame the keys that are there.
func TestAMissingKeyDoesNotBlameTheOthers(t *testing.T) {
	now := time.Now()
	tok := newToken(t, now, pivattest.TouchAlways, fakeSerial)
	k := tok.keys()
	k.Touch = nil
	r := Inspect(k, anchorsOf(t, tok.piv), now)
	s := nothing(Shows, "9c")
	s.Holds["9a"] = true
	tx := text(Advice(r, s))
	if strings.Contains(tx, "sign-in key") || strings.Contains(tx, "never replaces") {
		t.Errorf("a key that is fine is blamed:\n%s", tx)
	}
}

// Every explanation line is plain text no shell acts on, and a pasted block runs only its command lines.
func TestOnlyCommandLinesRunWhenABlockIsPasted(t *testing.T) {
	r, _ := missingBoth(t)
	now := time.Now()
	tokC := newToken(t, now, pivattest.TouchCached, fakeSerial)
	rBad := Inspect(tokC.keys(), anchorsOf(t, tokC.piv), now)
	var blocks [][]string
	for _, show := range []Visibility{CannotShow, Shows, NotYubiKey} {
		s := nothing(show, "9a", "9c")
		s.Given = [][2]string{{"roots", "a b.pem"}}
		blocks = append(blocks, Advice(r, s))
	}
	retired := nothing(Shows, "9a", "95")
	retired.Touch = "95"
	blocks = append(blocks, Advice(r, retired))
	bad := nothing(Shows)
	bad.Holds = map[string]bool{"9a": true, "9c": true, "82": false, "9e": false}
	blocks = append(blocks, Advice(rBad, bad))
	for _, block := range blocks {
		var want []string
		for _, l := range block {
			switch {
			case strings.HasPrefix(l, "#"):
				if !SafeProse(l) {
					t.Errorf("a # line a shell may act on: %q", l)
				}
			case strings.HasPrefix(l, "sh -c '"):
				want = append(want, "ykman", "ykman", "ykman") // the check, the key, the certificate
			default:
				want = append(want, strings.Fields(l)[0])
			}
		}
		for _, sh := range pasteShells(t) {
			if got := runBlock(t, sh, block); !slices.Equal(got, want) {
				t.Errorf("%v ran %v, want %v:\n%s", sh, got, want, text(block))
			}
		}
	}
}

// pasteShells is the shells a block is pasted into that do not stop at a failed command, with and without
// pipefail. A shell with errexit would stop at the check line itself (ykman fails for an empty slot), which is safe.
func pasteShells(t *testing.T) [][]string {
	var out [][]string
	for _, sh := range [][]string{{"sh"}, {"bash"}, {"bash", "-o", "pipefail"}, {"zsh", "-f", "-i"}, {"zsh", "-f", "-i", "-o", "pipefail"}} {
		if _, err := exec.LookPath(sh[0]); err == nil {
			out = append(out, sh)
		}
	}
	return out
}

// runBlock pastes block into the shell with stub ykman, port49 and every other tool, and says which stubs ran.
func runBlock(t *testing.T, sh []string, block []string) []string {
	return firstWords(runBlockWith(t, sh, block, false, "Error"))
}

func firstWords(cmds []string) []string {
	var out []string
	for _, c := range cmds {
		if f := strings.Fields(c); len(f) > 0 {
			out = append(out, f[0])
		}
	}
	return out
}

// ykmanSays is what ykman prints for "piv keys info SLOT", word for word as seen on a real YubiKey 5C NFC (firmware
// 5.8.0): ykman 5.8.0 prints an empty slot as "Error: No key stored in slot 95 (RETIRED20)." and Ubuntu's ykman 5.2.1 as
// "ERROR: No key stored in slot 95 (RETIRED20)."; both print a stored key as its metadata, "Key slot: 95 (RETIRED20)",
// "Origin: IMPORTED". The slot is in capitals with its name (yubikit SLOT.__str__ is f"{int(self):02X} ({self.name})").
func ykmanSays(slot string, keyStored bool, style string) (text string, status int) {
	names := map[string]string{"9a": "AUTHENTICATION", "9c": "SIGNATURE", "9d": "KEY_MANAGEMENT", "9e": "CARD_AUTH"}
	for i, id := range RetiredSlots {
		names[id] = fmt.Sprintf("RETIRED%d", i+1)
	}
	label := fmt.Sprintf("%s (%s)", strings.ToUpper(slot), names[slot])
	if keyStored {
		return "Key slot:              " + label + "\nAlgorithm:             ECCP256\nOrigin:                IMPORTED\n", 0
	}
	return style + ": No key stored in slot " + label + ".\n", 1
}

// ykmanStyles are the two spellings of ykman's error prefix seen on the real key.
var ykmanStyles = []string{"Error", "ERROR"}

// runBlockWith pastes block with a ykman stub that says a key is stored in every slot when keyStored, else none; it
// returns every stub command run, with its arguments.
func runBlockWith(t *testing.T, sh []string, block []string, keyStored bool, style string) []string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	for _, name := range []string{"ykman", "port49", "openssl", "cp", "rm", "cat", "echo2"} {
		body := "#!/bin/sh\necho " + name + ` "$@" >> ` + log + "\n"
		if name == "ykman" {
			body += "case \"$*\" in\n"
			for _, slot := range append([]string{"9a", "9c", "9d", "9e"}, RetiredSlots...) {
				text, status := ykmanSays(slot, keyStored, style)
				body += fmt.Sprintf("\"piv keys info %s\") printf '%%b' '%s' >&2; exit %d;;\n", slot, strings.ReplaceAll(text, "'", ""), status)
			}
			body += "esac\n"
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(sh[0], sh[1:]...)
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "HOME=" + dir, "ZDOTDIR=" + dir}
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(strings.Join(block, "\n") + "\nexit\n")
	_ = cmd.Run() // "#" is not a command in an interactive zsh: its complaint is not the point
	b, _ := os.ReadFile(log)
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// Over randomised listings, versions and errors, no generate line names a slot where anything is listed, a
// read failed, nothing was listed cleanly, or the firmware cannot show every key.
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
	versions := [][2]int{{0, 0}, {5, 27}, {5, 30}, {5, 43}, {5, 74}, {4, 3}, {6, 0}}
	makers := []string{"Yubico (www.yubico.com)", "", "OpenSC project"}
	n := 0
	for i := 0; i < 6000; i++ {
		r := reports[rng.IntN(len(reports))]
		s := Slots{Session: []string{"9a", "9e"}[rng.IntN(2)], Touch: all[rng.IntN(len(all))], Holds: map[string]bool{},
			Nothing: map[string]bool{}, Doubt: map[string]bool{}, Several: rng.IntN(5) == 0}
		fw, maker := versions[rng.IntN(len(versions))], makers[rng.IntN(len(makers))]
		switch {
		case !strings.HasPrefix(maker, "Yubico"):
			s.Show = NotYubiKey
		case FirmwareShowsKeys(fw):
			s.Show = Shows
		}
		// Each slot: listed, nothing listed cleanly, a read that failed, or not read at all.
		for _, sl := range append(all, "9a", "9e") {
			switch rng.IntN(4) {
			case 0:
				s.Holds[sl] = true
			case 1:
				s.Holds[sl], s.Nothing[sl] = false, true
			case 2:
				s.Holds[sl], s.Doubt[sl] = true, true
			}
		}
		for _, l := range Advice(r, s) {
			if strings.HasPrefix(l, "#") && !SafeProse(l) {
				t.Fatalf("%q", l)
			}
			if strings.HasPrefix(l, "#") || !strings.Contains(l, "ykman piv keys generate") {
				continue
			}
			n++
			sl := slotOfGen(l)
			if !strings.HasPrefix(l, "sh -c 'if ykman piv keys info "+sl+" 2>&1 | grep -qi \"No key stored in slot "+sl+"\"; then ykman piv keys generate") {
				t.Fatalf("a make command without its guard: %q", l)
			}
			if s.Holds[sl] || s.Doubt[sl] || !s.Nothing[sl] || s.Show != Shows || s.Several {
				t.Fatalf("%q: holds %v doubt %v nothing %v, show %v, several %v, firmware %v maker %q",
					l, s.Holds[sl], s.Doubt[sl], s.Nothing[sl], s.Show, s.Several, fw, maker)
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
		{"config names 84", "", "84", map[string]hwkey.Key{"9c": good.touch}, "84", 0},
		{"the flag beats the config", "86", "84", nil, "86", 0},
	}
	for _, c := range cases {
		f := &fakeOpen{keys: c.keys}
		holds := map[string]bool{}
		slot, _, _ := ChooseTouch(c.want, c.cfg, f.open, usable, nil, holds)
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
	slot, k, _ := ChooseTouch("", "", (&fakeOpen{keys: keys}).open, usable, nil, holds)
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

func TestFirmwareShowsKeys(t *testing.T) {
	// Versions as libykcs11 packs them: minor*10 + patch.
	for fw, want := range map[[2]int]bool{{5, 27}: false, {5, 30}: true, {5, 43}: true, {5, 74}: true, {4, 99}: false, {6, 0}: true, {}: false} {
		if FirmwareShowsKeys(fw) != want {
			t.Errorf("firmware %v", fw)
		}
	}
}

func TestSafeProseRefusesWhatAShellActsOn(t *testing.T) {
	if !SafeProse("# Slot 82 is in use, so port49 reads slots 83 and 84: see above.") {
		t.Error("plain prose refused")
	}
	for _, bad := range []string{"# run `ykman piv info`", "# $(ykman piv info)", "# (see above)", "# it's", `# say "no"`, "# a; b", "# a & b", "# a | b",
		"# a > b", "# a < b", "# *", "# ?", `# a\b`, "# a ~ b", "# a #b", "# a !b", "# {a}", "# [a]", "# a = b", "ykman piv info"} {
		if SafeProse(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The line that makes a key runs only if the YubiKey says no key is stored in the slot, in the capitals and with the
// slot name ykman prints: pasting the whole block over a slot that holds a key makes nothing, and says so. This holds
// in every slot port49 offers, and in shells with pipefail and errexit.
func TestAPastedBlockMakesNothingOverAKey(t *testing.T) {
	r, _ := missingBoth(t)
	for _, slot := range []string{"9c", "82", "90", "95"} {
		s := nothing(Shows, "9a", slot)
		s.Touch = slot
		block := Advice(r, s)
		shells := append(pasteShells(t), []string{"sh", "-e"}, []string{"bash", "-e", "-o", "pipefail"})
		for _, sh := range shells {
			if _, err := exec.LookPath(sh[0]); err != nil {
				continue
			}
			for _, style := range ykmanStyles {
				ran := runBlockWith(t, sh, block, true, style)
				for _, c := range ran {
					if strings.Contains(c, "generate") {
						t.Errorf("%v, slot %s: made something over a stored key: %q", sh, slot, ran)
					}
				}
				if slices.Contains(sh, "-e") {
					continue // stops at the check line, which fails for an empty slot: safe, and nothing more to see
				}
				ran = runBlockWith(t, sh, block, false, style)
				if !strings.Contains(strings.Join(ran, "\n"), "keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy ALWAYS "+slot) {
					t.Errorf("%v, slot %s, %s: made nothing over an empty slot: %q", sh, slot, style, ran)
				}
			}
		}
	}
}

// The make line says so when its check stops it.
func TestTheMakeLineSaysWhenItStops(t *testing.T) {
	line := askTheKey("9a", "NEVER")[2]
	dir := t.TempDir()
	text, _ := ykmanSays("9a", true, "Error")
	stub := "#!/bin/sh\nprintf '%s' '" + text + "'\nexit 0\n"
	os.WriteFile(filepath.Join(dir, "ykman"), []byte(stub), 0o755)
	cmd := exec.Command("sh", "-c", line)
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Nothing was made: slot 9a holds a key, or ykman could not say") {
		t.Errorf("%v: %s", err, out)
	}
}

// port49 never calls a slot empty in its own words, and if ykman shows a key there it says what to run instead.
func TestIfYkmanShowsAKeyTheNextSlotIsWrittenOut(t *testing.T) {
	r, _ := missingBoth(t)
	s := nothing(Shows, "9a", "9c")
	s.Holds["82"], s.Holds["9e"] = false, false
	s.Given = [][2]string{{"roots", "r.pem"}, {"token", "2"}}
	tx := text(Advice(r, s))
	for _, want := range []string{"port49 sees no key in slot 9c, but it cannot see every key. ykman checks.", "port49 sees no key in slot 9a, but it cannot see every key. ykman checks.",
		"# If ykman shows a key in slot 9c, do not make one there. Run this instead.\nport49 hwkey setup --roots r.pem --token 2 --touch-slot 82\n",
		"# If ykman shows a key in slot 9a, do not make one there. Run this instead.\nport49 hwkey setup --roots r.pem --token 2 --session-slot 9e"} {
		if !strings.Contains(tx+"\n", want) {
			t.Errorf("missing %q:\n%s", want, tx)
		}
	}
	for _, bad := range []string{"found slot", "is empty", "empty. ", "you are there now"} {
		if strings.Contains(tx, bad) {
			t.Errorf("port49 says %q:\n%s", bad, tx)
		}
	}
	if strings.Contains(tx, "port49 does not see that key, so plain port49 hwkey setup would offer slot 9c again") == false {
		t.Errorf("the repeat offer is not said:\n%s", tx)
	}
	if false {
		t.Errorf("port49 calls a slot empty:\n%s", tx)
	}
	// With no other slot read, the person is told to free one, and no command is printed for it.
	tx = text(Advice(r, nothing(Shows, "9a", "9c")))
	if !strings.Contains(tx, "If ykman shows a key in slot 9c, leave it alone") || strings.Contains(tx, "--touch-slot") {
		t.Errorf("\n%s", tx)
	}
}
