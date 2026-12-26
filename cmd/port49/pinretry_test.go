package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/hwkey"
	"github.com/blanketfish/port49/internal/hwkey/hwfake"
)

// pinToken is a token that checks PINs: it takes only "right", and says its flags as a token would.
type pinToken struct {
	*hwfake.Key
	left    int // tries before the lock
	tries   int
	flagsAt func(left int) (low, final bool) // what the token's flags say with this many tries left
	unknown bool                             // the token cannot be asked for its flags
}

func newPinToken(t *testing.T, left int) *pinToken {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := hwfake.New(k, "/m", "123")
	f.SetState(hwkey.Locked)
	return &pinToken{Key: f, left: left, flagsAt: func(n int) (bool, bool) { return n <= 2, n <= 1 }}
}

func (k *pinToken) Unlock(pin []byte) error {
	ok := string(pin) == "right"
	clear(pin)
	k.tries++
	if ok {
		k.Key.SetState(hwkey.Present)
		return nil
	}
	k.left--
	low, final := k.flagsAt(k.left)
	return &hwkey.PINError{Low: low, Final: final, Blocked: k.left <= 0}
}
func (k *pinToken) PINBlocked() bool { return k.left <= 0 }
func (k *pinToken) PINTries() (low, final, known bool) {
	low, final = k.flagsAt(k.left)
	return low, final, !k.unknown
}

// typingPINs makes the person type these PINs, in order; it records what was asked and whether each was cleared.
func typingPINs(t *testing.T, pins ...string) *[]string {
	t.Helper()
	var asked []string
	saved := readPIN
	readPIN = func(label string) ([]byte, error) {
		if len(asked) >= len(pins) {
			t.Fatalf("asked for a PIN %d times", len(asked)+1)
		}
		asked = append(asked, label)
		return []byte(pins[len(asked)-1]), nil
	}
	t.Cleanup(func() { readPIN = saved })
	return &asked
}

func atATerminal(t *testing.T, yes bool) {
	saved := loginStdinIsTerminal
	loginStdinIsTerminal = func() bool { return yes }
	t.Cleanup(func() { loginStdinIsTerminal = saved })
}

func TestAWrongPINThenTheRightOneAtATerminalIsOneLogin(t *testing.T) {
	atATerminal(t, true)
	asked := typingPINs(t, "wrong", "right")
	k := newPinToken(t, 3)
	k.flagsAt = func(n int) (bool, bool) { return false, false } // a token with tries to spare says nothing
	var sf sessionFlags
	var out bytes.Buffer
	if !unlockForAgent(&sf, k, &out) {
		t.Fatalf("the login ended: %s", out.String())
	}
	if len(*asked) != 2 || k.tries != 2 || string(sf.pin) != "right" || !strings.Contains(out.String(), "Wrong PIN. Try again:") {
		t.Fatalf("asked %d, tries %d, pin %q, said %q", len(*asked), k.tries, sf.pin, out.String())
	}
}

func TestTwoWrongPINsEndTheLoginWithTheLastTryLeft(t *testing.T) {
	atATerminal(t, true)
	asked := typingPINs(t, "a", "b")
	k := newPinToken(t, 3)
	var sf sessionFlags
	var out bytes.Buffer
	if unlockForAgent(&sf, k, &out) {
		t.Fatal("two wrong PINs unlocked")
	}
	if len(*asked) != 2 || k.tries != 2 || k.left != 1 || sf.pin != nil {
		t.Fatalf("asked %d, tries %d, left %d", len(*asked), k.tries, k.left)
	}
	if !strings.Contains(out.String(), "one try is left") {
		t.Fatalf("the end does not say one try is left: %q", out.String())
	}
}

// The token's flags are read fresh before each ask: a final try is never a second ask.
func TestNoSecondAskWhenTheTokenSaysThisWasTheFinalTry(t *testing.T) {
	atATerminal(t, true)
	asked := typingPINs(t, "wrong")
	k := newPinToken(t, 2) // the first wrong PIN leaves 1: the token's FINAL_TRY flag
	var sf sessionFlags
	var out bytes.Buffer
	if unlockForAgent(&sf, k, &out) || len(*asked) != 1 || k.tries != 1 {
		t.Fatalf("asked %d tries %d: %s", len(*asked), k.tries, out.String())
	}
}

func TestTheFinalTryFlagBeforeTheSecondAskStopsItEvenIfTheErrorDidNotSayIt(t *testing.T) {
	atATerminal(t, true)
	asked := typingPINs(t, "wrong")
	k := newPinToken(t, 3)
	// the refusal itself carries no flags (an older module), the token's fresh read does
	k.flagsAt = func(n int) (bool, bool) { return true, n <= 2 }
	wrapped := &quietRefusal{pinToken: k}
	var sf sessionFlags
	var out bytes.Buffer
	if unlockForAgent(&sf, wrapped, &out) || len(*asked) != 1 {
		t.Fatalf("asked %d: %s", len(*asked), out.String())
	}
}

type quietRefusal struct{ *pinToken }

func (k *quietRefusal) Unlock(pin []byte) error {
	if err := k.pinToken.Unlock(pin); err != nil {
		return &hwkey.PINError{}
	}
	return nil
}

func TestTheFinalTryFlagBeforeTheFirstAskIsSaidAndAsksOnce(t *testing.T) {
	atATerminal(t, true)
	asked := typingPINs(t, "wrong")
	k := newPinToken(t, 1)
	var sf sessionFlags
	var out bytes.Buffer
	if unlockForAgent(&sf, k, &out) || len(*asked) != 1 {
		t.Fatalf("asked %d: %s", len(*asked), out.String())
	}
	if !strings.Contains(out.String(), "only one try is left") {
		t.Fatalf("before the ask: %q", out.String())
	}
}

func TestFewTriesLeftIsSaidBeforeThePersonTypes(t *testing.T) {
	atATerminal(t, true)
	typingPINs(t, "right")
	k := newPinToken(t, 2)
	var sf sessionFlags
	var out bytes.Buffer
	if !unlockForAgent(&sf, k, &out) || !strings.Contains(out.String(), "few tries are left") {
		t.Fatalf("%q", out.String())
	}
}

func TestALockedTokenIsNeverAsked(t *testing.T) {
	atATerminal(t, true)
	asked := typingPINs(t)
	k := newPinToken(t, 0)
	var sf sessionFlags
	var out bytes.Buffer
	if unlockForAgent(&sf, k, &out) || len(*asked) != 0 || k.tries != 0 || !strings.Contains(out.String(), "PIN is blocked") {
		t.Fatalf("asked %d: %s", len(*asked), out.String())
	}
}

func TestNoTerminalIsOneTry(t *testing.T) {
	atATerminal(t, false)
	asked := typingPINs(t, "wrong")
	k := newPinToken(t, 3)
	var sf sessionFlags
	var out bytes.Buffer
	if unlockForAgent(&sf, k, &out) || len(*asked) != 1 || k.tries != 1 || strings.Contains(out.String(), "Try again") {
		t.Fatalf("asked %d tries %d: %s", len(*asked), k.tries, out.String())
	}
}

func TestAnErrorThatIsNotAWrongPINIsNotRetried(t *testing.T) {
	atATerminal(t, true)
	asked := typingPINs(t, "x", "y")
	k := &failingKey{Key: newPinToken(t, 3).Key, err: errors.New("the token went away")}
	var sf sessionFlags
	var out bytes.Buffer
	if unlockForAgent(&sf, k, &out) || len(*asked) != 1 {
		t.Fatalf("asked %d: %s", len(*asked), out.String())
	}
}

type failingKey struct {
	*hwfake.Key
	err error
}

func (k *failingKey) Unlock(pin []byte) error { clear(pin); return k.err }

// A token that cannot say how many tries are left is asked once: nothing says this is not the last.
func TestATokenThatCannotSayItsTriesIsAskedOnce(t *testing.T) {
	atATerminal(t, true)
	asked := typingPINs(t, "wrong", "right")
	k := newPinToken(t, 3)
	k.unknown = true
	var sf sessionFlags
	var out bytes.Buffer
	if unlockForAgent(&sf, k, &out) || len(*asked) != 1 {
		t.Fatalf("asked %d: %s", len(*asked), out.String())
	}
}

// The tests ask their PIN through readPIN, so a terminal is taken to be there; the test of finding 6 asks the real answer.
func init() { pinAvailable = func() bool { return true } }

// Review findings 12 to 15: the second ask depends on what the key's own refusal of this run's wrong PIN says,
// and on nothing else that could make it ask more.

// Never a third ask, whatever the token says: with tries to spare, two wrong PINs still end the run.
func TestNeverAThirdAsk(t *testing.T) {
	atATerminal(t, true)
	asked := typingPINs(t, "a", "b", "c")
	k := newPinToken(t, 9)
	k.flagsAt = func(int) (bool, bool) { return false, false }
	var sf sessionFlags
	var out bytes.Buffer
	if unlockForAgent(&sf, k, &out) || len(*asked) != 2 || k.tries != 2 {
		t.Fatalf("asked %d, tries %d: %s", len(*asked), k.tries, out.String())
	}
}

// A refusal that says the next wrong PIN locks the key is believed, whatever the cached count says.
func TestTheRefusalsOwnFinalTryIsBelievedOverTheCachedCount(t *testing.T) {
	atATerminal(t, true)
	asked := typingPINs(t, "a", "b")
	k := newPinToken(t, 9)
	k.flagsAt = func(int) (bool, bool) { return false, false } // the cached count: plenty
	refusing := &sayingFinal{pinToken: k}
	var sf sessionFlags
	var out bytes.Buffer
	if unlockForAgent(&sf, refusing, &out) || len(*asked) != 1 {
		t.Fatalf("asked %d: %s", len(*asked), out.String())
	}
}

type sayingFinal struct{ *pinToken }

func (k *sayingFinal) Unlock(pin []byte) error {
	_ = k.pinToken.Unlock(pin)
	return &hwkey.PINError{Final: true}
}

// A token that says its PIN is blocked is not asked again, even when its refusal and its tries flags did not say.
func TestABlockedTokenIsNotAskedAgain(t *testing.T) {
	atATerminal(t, true)
	asked := typingPINs(t, "a", "b")
	k := newPinToken(t, 9)
	k.flagsAt = func(int) (bool, bool) { return false, false }
	blocked := &blockedAfterOne{pinToken: k}
	var sf sessionFlags
	var out bytes.Buffer
	if unlockForAgent(&sf, blocked, &out) || len(*asked) != 1 {
		t.Fatalf("asked %d: %s", len(*asked), out.String())
	}
}

type blockedAfterOne struct{ *pinToken }

func (k *blockedAfterOne) Unlock(pin []byte) error {
	_ = k.pinToken.Unlock(pin)
	return &hwkey.PINError{} // no flags in the refusal
}
func (k *blockedAfterOne) PINBlocked() bool { return k.tries >= 1 }

// Each wrong PIN the person typed is cleared at once (the key clears its own copy).
func TestEachWrongPINIsClearedAtOnce(t *testing.T) {
	atATerminal(t, true)
	var typed [][]byte
	saved := readPIN
	readPIN = func(string) ([]byte, error) {
		p := []byte("wrong")
		typed = append(typed, p)
		return p, nil
	}
	t.Cleanup(func() { readPIN = saved })
	k := newPinToken(t, 9)
	k.flagsAt = func(int) (bool, bool) { return false, false }
	keeping := &keepsWhatItIsGiven{pinToken: k}
	var sf sessionFlags
	var out bytes.Buffer
	unlockForAgent(&sf, keeping, &out)
	if len(typed) != 2 {
		t.Fatalf("asked %d times", len(typed))
	}
	for i, p := range typed {
		if !bytes.Equal(p, make([]byte, len(p))) {
			t.Errorf("the PIN typed on ask %d was not cleared: %q", i+1, p)
		}
	}
}

// keepsWhatItIsGiven is a key that refuses every PIN.
type keepsWhatItIsGiven struct {
	*pinToken
	given [][]byte
}

func (k *keepsWhatItIsGiven) Unlock(pin []byte) error {
	k.given = append(k.given, pin)
	k.tries++
	k.left--
	return &hwkey.PINError{}
}
