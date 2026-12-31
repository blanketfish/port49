package hwkeysetup

import (
	"fmt"
	"regexp"
	"strings"
)

// Visibility is whether ykman can show a key that has no certificate, which decides whether a slot with nothing
// listed may be offered for a new key.
type Visibility int

const (
	// CannotShow is the zero value and the safe one: firmware older than 5.3, or a version that could not be read.
	// A key with no certificate may be in a slot and neither port49 nor ykman shows it.
	CannotShow Visibility = iota
	// Shows: the firmware is 5.3 or later, so `ykman piv keys info SLOT` shows any key.
	Shows
	// NotYubiKey: the token is not a YubiKey, and ykman would act on another device.
	NotYubiKey
)

// Slots is what Advice is told about the slots it works on.
type Slots struct {
	// Session is 9a, or 9e for a site that keeps the sign-in key there. Touch is 9c, or 82 to 95.
	Session, Touch string
	// Holds is, for each slot that was probed, whether it is in use or in doubt: anything listed in it, of any
	// class or key type, or any error on the way. A slot absent from the map was not probed and is never offered.
	Holds map[string]bool
	// Doubt is the slots in Holds that could not be read (an error, not a listed object).
	Doubt map[string]bool
	// Nothing is the slots where port49 sees no key and nothing went wrong (pkcs11.ErrNoKey). That is not "empty": a key
	// libykcs11 does not list looks the same. Only these slots are offered, behind ykman's own check.
	Nothing map[string]bool
	// Show is what ykman can show of this token.
	Show Visibility
	// Several is more than one YubiKey plugged in: ykman would need --device with a serial, which port49 never
	// prints, so no ykman line is printed.
	Several bool
	// Given is the flags the person gave (name without dashes, value), repeated in the next command.
	Given [][2]string
}

// safeProse is every character a "# " line may hold: nothing a shell acts on (no backtick, $, quote, parenthesis,
// semicolon, ampersand, pipe, redirection, glob or backslash).
var safeProse = regexp.MustCompile(`^# [A-Za-z0-9 .,:/-]*$`)

// SafeProse reports whether a printed advice line that starts with "#" can be pasted into any shell harmlessly.
func SafeProse(line string) bool { return safeProse.MatchString(line) }

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

func quote(v string) string {
	if shellSafe.MatchString(v) {
		return v
	}
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

// portLine is `port49 hwkey setup` with the flags the person gave, but for the ones in with, which replace theirs.
func (s Slots) portLine(with ...[2]string) string {
	words := []string{"port49 hwkey setup"}
	replaced := map[string]bool{}
	for _, w := range with {
		replaced[w[0]] = true
	}
	for _, g := range s.Given {
		if !replaced[g[0]] {
			words = append(words, "--"+g[0], quote(g[1]))
		}
	}
	for _, w := range with {
		words = append(words, "--"+w[0], quote(w[1]))
	}
	return strings.Join(words, " ")
}

// Advice is the commands that fix what Report found wrong, empty when it is ready. ykman, not port49, asks for the
// PIV management key, so no line names one; none names a serial, PIN or PUK.
//
// A `ykman piv keys generate` line replaces any key already in its slot, so one is printed only for a slot that
// the token listed cleanly with nothing in it (Nothing), on a YubiKey whose firmware lets ykman show every key,
// and the line itself asks ykman first and makes nothing unless ykman says no key is stored there. A slot with
// anything listed in it, or any doubt, is in use: it is left alone and the next slot is named. On older firmware
// no make line is printed at all.
//
// Every explanation is a "# " line of SafeProse, so pasting a block into any shell runs only its command lines.
// The steps run in the order that works on a new key: the key (`keys generate`, which writes the public key
// file), then its certificate.
func Advice(r Report, s Slots) []string {
	if r.Ready {
		return nil
	}
	if s.Session == "" {
		s.Session = "9a"
	}
	if s.Touch == "" {
		s.Touch = "9c"
	}
	sessionMissing, touchMissing := r.Failed(CheckSessionSlot), r.Failed(CheckTouchSlot)
	// "not checked" is a check that never ran because another failed: it says nothing about the key.
	sessionBad := s.Holds[s.Session] && (sessionMissing || r.failedForReal(CheckSessionAttested))
	touchBad := s.Holds[s.Touch] && (touchMissing || r.failedForReal(CheckTouchAttested) || r.failedForReal(CheckTouchPolicy))
	if !sessionMissing && !touchMissing && !sessionBad && !touchBad {
		return nil
	}
	ykmanOK := !s.Several && s.Show != NotYubiKey

	var out, steps []string
	var made []string      // slots a make line was printed for
	var gated, tooOld bool // a slot needed a ykman command and none may be printed; none may be made on this firmware
	slot := func(sl, why, touch string) {
		switch {
		case s.Holds[sl] || !s.Nothing[sl]:
			// in use, in doubt or not read: handled below
		case !ykmanOK:
			gated = true
		case s.Show == CannotShow:
			tooOld = true
		default:
			steps = append(steps, fmt.Sprintf("# port49 sees no key in slot %s, but it cannot see every key. ykman checks. %s", sl, why))
			steps = append(steps, askTheKey(sl, touch)...)
			made = append(made, sl)
		}
	}
	if sessionMissing {
		slot(s.Session, "It is who you are, used all day.", "NEVER")
	}
	if touchMissing {
		slot(s.Touch, "This is the key you touch to show that you are there. Touch it when it blinks.", "ALWAYS")
	}

	// A slot that could not be read is in use, and the person is told why that is.
	for _, sl := range []string{s.Session, s.Touch} {
		if s.Doubt[sl] && (sl == s.Session && sessionMissing || sl == s.Touch && touchMissing) {
			out = append(out, fmt.Sprintf("# port49 could not read slot %s completely, so it treats the slot as in use.", sl))
		}
	}
	// A slot nothing was read from at all is not offered either.
	for _, sl := range []string{s.Session, s.Touch} {
		_, probed := s.Holds[sl]
		if (sl == s.Session && sessionMissing || sl == s.Touch && touchMissing) && !probed && !s.Nothing[sl] {
			out = append(out, fmt.Sprintf("# port49 did not read slot %s, so it does not treat it as empty.", sl))
		}
	}

	if gated {
		if s.Several {
			out = append(out, "# More than one YubiKey is plugged in, and ykman cannot be told which one port49 means without printing its serial number. "+
				"Unplug all but one, then run port49 hwkey setup again.")
		} else {
			out = append(out, "# This token is not a YubiKey, so port49 prints no ykman commands for it.")
		}
	}

	if tooOld {
		out = append(out, "# This YubiKey is too old for port49 to see every key on it. A key without a certificate does not show, "+
			"and making a key over one destroys it for good.",
			"# So port49 prints no command that makes a key on it. Use a YubiKey with firmware 5.3 or later.",
			"# Or, if this YubiKey has never held a smart card key, see the page Firmware older than 5.3 in the port49 docs.")
	}
	if len(steps) > 0 {
		out = append(out, "# ykman piv keys info needs ykman 5.2.1 or later. If ykman --version shows an older one, stop and upgrade ykman first.")
	}
	out = append(out, steps...)
	if len(steps) > 0 {
		out = append(out, "# Run these lines once. Running them again does nothing once the key is made.",
			"# Then run port49 hwkey setup again.", s.portLine(s.slotFlags()...))
		for _, sl := range made {
			out = append(out, s.otherSlot(sl)...)
		}
	}

	// A key port49 cannot use stays as it is.
	if touchBad {
		if s.Doubt[s.Touch] {
			out = append(out, fmt.Sprintf("# port49 could not read slot %s completely, so it does not use it for the touch key. port49 never replaces a key.", s.Touch))
		} else {
			out = append(out, fmt.Sprintf("# Slot %s holds a key port49 cannot use as the touch key, see above. port49 never replaces a key.", s.Touch))
		}
		if next := nextFree(s.Touch, s.Holds); next != "" {
			out = append(out, "# Keep it, and put the touch key in another slot. This run reads that slot first.",
				s.portLine([2]string{"touch-slot", next}))
		} else {
			out = append(out, "# Every slot port49 can use for the touch key, 9c and 82 to 95, is in use or could not be read. "+
				"Free one you no longer need yourself, then run port49 hwkey setup again.")
			if ykmanOK {
				out = append(out, "ykman piv info")
			}
		}
	}
	if sessionBad {
		why := ", see above"
		for _, c := range r.Checks {
			if c.Name == CheckSessionAttested && strings.Contains(c.Why, "needs a touch each time") {
				why = ", because it needs a touch each time it signs and port49 signs with it all day"
			}
		}
		if s.Doubt[s.Session] {
			out = append(out, fmt.Sprintf("# port49 could not read slot %s completely, so it does not use it for the sign-in key. port49 never replaces a key.", s.Session))
		} else {
			out = append(out, fmt.Sprintf("# Slot %s holds a key port49 cannot use as the sign-in key%s. port49 never replaces a key.", s.Session, why))
		}
		other := map[string]string{"9a": "9e", "9e": "9a"}[s.Session]
		if h, probed := s.Holds[other]; probed && !h {
			out = append(out, fmt.Sprintf("# Slot %s is the other place for it. This run reads that slot first.", other),
				s.portLine([2]string{"sign-in-slot", other}))
		} else {
			out = append(out, fmt.Sprintf("# Its other place, slot %s, is in use or could not be read. Free a slot you no longer need yourself, "+
				"then run port49 hwkey setup again.", other))
		}
	}
	return out
}

// slotFlags is the slot flags the next command needs, when the person did not give them.
func (s Slots) slotFlags() [][2]string {
	var f [][2]string
	if s.Touch != "9c" {
		f = append(f, [2]string{"touch-slot", s.Touch})
	}
	if s.Session != "9a" {
		f = append(f, [2]string{"sign-in-slot", s.Session})
	}
	return f
}

// askTheKey is the steps that make a key in sl: first the YubiKey itself is asked whether a key is stored there (its
// own step, which the person sees), then one line that makes the key and its certificate only if the YubiKey says
// no key is stored there, so that pasting the whole block cannot replace a key. ykman prints the slot in capitals
// ("No key stored in slot 9A (AUTHENTICATION)."), so the match ignores case. The line runs in its own sh -c so it
// works the same in sh, bash, zsh and fish, and a shell with pipefail or errexit does not stop it (a failed check
// is how an empty slot looks). When the check stops the line it says so.
func askTheKey(sl, touch string) []string {
	return []string{
		"ykman piv keys info " + sl,
		"# Go on only if it says No key stored in slot " + sl + ". If it shows a key, stop: the slot is in use.",
		fmt.Sprintf(`sh -c 'if ykman piv keys info %s 2>&1 | grep -qi "No key stored in slot %s"; then `+
			"ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy %s %s port49-%s.pub.pem && "+
			`ykman piv certificates generate --subject "CN=port49 %s" %s port49-%s.pub.pem; `+
			`else echo "Nothing was made: slot %s holds a key, or ykman could not say. Read the step above."; fi'`,
			sl, sl, touch, sl, sl, sl, sl, sl, sl),
	}
}

// nextFree is the first slot in the touch-slot order, other than cur, that was probed and has nothing in it or
// doubt about it, or "".
func nextFree(cur string, holds map[string]bool) string {
	for _, s := range TouchSlots {
		if h, probed := holds[s]; s != cur && probed && !h {
			return s
		}
	}
	return ""
}

// otherSlot is what to do if ykman shows a key in sl, where port49 saw nothing: leave it, and run setup for the next
// free slot that was read, with the flags the person gave.
func (s Slots) otherSlot(sl string) []string {
	flag, next := "touch-slot", ""
	if sl == s.Session {
		flag = "sign-in-slot"
		if o := map[string]string{"9a": "9e", "9e": "9a"}[sl]; o != "" {
			if h, probed := s.Holds[o]; probed && !h {
				next = o
			}
		}
	} else {
		next = nextFree(sl, s.Holds)
	}
	if next == "" {
		return []string{fmt.Sprintf("# If ykman shows a key in slot %s, leave it alone. Every other slot port49 can use is in use or was not read, "+
			"so free one you no longer need yourself first.", sl)}
	}
	with := [][2]string{{flag, next}}
	for _, f := range s.slotFlags() {
		if f[0] != flag {
			with = append(with, f)
		}
	}
	return []string{fmt.Sprintf("# If ykman shows a key in slot %s, do not make one there. Run this instead.", sl), s.portLine(with...),
		fmt.Sprintf("# port49 does not see that key, so plain port49 hwkey setup would offer slot %s again. Use the command above.", sl)}
}
