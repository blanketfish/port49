package hwkeysetup

import (
	"fmt"
	"regexp"
	"strings"
)

// Visibility is how much of a token's keys port49 and ykman can show, which decides what a slot with nothing
// listed means.
type Visibility int

const (
	// CannotShow is the zero value and the safe one: a key with no certificate may be in a slot and neither
	// port49 nor ykman shows it (firmware older than 5.3, or a version that could not be read). Only the person can
	// know the slot is empty.
	CannotShow Visibility = iota
	// YkmanShows: the YubiKey's firmware is 5.3 or later, so `ykman piv keys info SLOT` shows any key, but port49's
	// own listing may not (a libykcs11 older than 2.6.1 hides some). The person asks the YubiKey.
	YkmanShows
	// PortShows: port49's own listing is complete (ListsEveryKey): a slot it found nothing in is empty.
	PortShows
	// NotYubiKey: the token is not a YubiKey, and ykman would act on another device.
	NotYubiKey
)

// Slots is what Advice is told about the slots it works on.
type Slots struct {
	// Session is 9a, or 9e for a site that keeps the session key there. Touch is 9c, or 82 to 95.
	Session, Touch string
	// Holds is, for each slot that was probed, whether it is in use or in doubt: anything listed in it, of any
	// class or key type, or any error on the way. A slot absent from the map was not probed and is never offered.
	Holds map[string]bool
	// Doubt is the slots in Holds that could not be read (an error, not a listed object).
	Doubt map[string]bool
	// Nothing is the slots whose listing was clean and showed nothing (pkcs11.ErrNoKey). Only these may be
	// generated into.
	Nothing map[string]bool
	// Said is the slots the person said are empty (--slot-is-empty). It counts only for a slot in Nothing.
	Said map[string]bool
	// Show is what port49 and ykman can show of this token.
	Show Visibility
	// Several is more than one YubiKey plugged in: ykman would need --device with a serial, which port49 never
	// prints, so no ykman line is printed.
	Several bool
	// Given is the flags the person gave (name without dashes, value), repeated in the next command, but for
	// --slot-is-empty, which is never repeated.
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
		if !replaced[g[0]] && g[0] != "slot-is-empty" {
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
// the token listed cleanly with nothing in it (Nothing) AND that is known empty: port49's own listing is complete
// on this token (PortShows), or the person said so (Said), which is their own word and costs them the key if
// they are wrong. A slot with anything listed in it, or any doubt (an error, a listing that may be cut short),
// is in use: it is left alone and the next slot is named. Where nothing can be shown (CannotShow) the advice
// says so in plain words and does not claim the slot is empty.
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
	var asked []string // slots the person is asked to look at or vouch for
	var gated bool     // a slot needed a ykman command and none may be printed
	slot := func(sl, why, touch string) {
		switch {
		case s.Holds[sl] || !s.Nothing[sl]:
			// in use, in doubt or not read: handled below
		case !ykmanOK:
			gated = true
		case s.Show == PortShows:
			steps = append(steps, fmt.Sprintf("# port49 found slot %s empty. %s", sl, why))
			steps = append(steps, askTheKey(sl, touch)...)
		case s.Said[sl]:
			steps = append(steps, fmt.Sprintf("# You said slot %s is empty. If it is not, the key in it is destroyed for good. %s", sl, why))
			steps = append(steps, askTheKey(sl, touch)...)
		default:
			asked = append(asked, sl)
		}
	}
	if sessionMissing {
		slot(s.Session, "It is who you are, used all day.", "NEVER")
	}
	if touchMissing {
		slot(s.Touch, "It is that you are there now. Its last line needs a touch: touch the key when it blinks.", "ALWAYS")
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

	if len(asked) > 0 {
		out = append(out, askFirst(s, asked)...)
	}
	if len(steps) > 0 {
		out = append(out, "# ykman piv keys info needs ykman 5.2.1 or later. With an older ykman, run ykman piv info and go on only if the slot is not listed.")
	}
	out = append(out, steps...)
	if len(steps) > 0 {
		out = append(out, "# Run these lines once. Running them again replaces the key they made.",
			"# Then run port49 hwkey setup again.", s.portLine(s.slotFlags()...))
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
				s.portLine([2]string{"session-slot", other}))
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
		f = append(f, [2]string{"session-slot", s.Session})
	}
	return f
}

// askTheKey is the steps that make a key in sl: first the YubiKey itself is asked whether a key is stored there (its
// own step, which the person sees), then one line that makes the key and its certificate only if the YubiKey says
// no key is stored there, so that pasting the whole block cannot replace a key. `ykman piv keys info` is in
// ykman 5.2.1 and later and needs YubiKey firmware 5.3 or later; with an older ykman, use `ykman piv info` and go on
// only if the slot is not listed.
func askTheKey(sl, touch string) []string {
	return []string{
		"ykman piv keys info " + sl,
		"# Go on only if it says No key stored in that slot. If it shows a key, stop: the slot is in use.",
		fmt.Sprintf(`ykman piv keys info %s 2>&1 | grep -q "No key stored in slot %s" && `+
			"ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy %s %s port49-%s.pub.pem && "+
			`ykman piv certificates generate --subject "CN=port49 %s" %s port49-%s.pub.pem`, sl, sl, touch, sl, sl, sl, sl, sl),
	}
}

// askFirst is what to say for slots that list nothing but are not known empty: the person looks, or vouches.
func askFirst(s Slots, slots []string) []string {
	var out []string
	words, isAre := "slot "+strings.Join(slots, " and "), "is"
	if len(slots) > 1 {
		words, isAre = "slots "+strings.Join(slots, " and "), "are"
	}
	if s.Show == YkmanShows {
		out = append(out, "# port49 cannot be sure "+words+" "+isAre+" empty: its listing may miss a key. Ask the YubiKey itself, one slot at a time.")
		for _, sl := range slots {
			out = append(out, "ykman piv keys info "+sl)
		}
		out = append(out, "# Go on only if it says No key stored in that slot. If it shows a key, the slot is in use: do not make a key there.",
			"# Then run port49 hwkey setup again with --slot-is-empty and the slot name added.")
	} else {
		out = append(out, "# This YubiKey cannot show every key: a key with no certificate does not show in port49 or in ykman, "+
			"so only you can know what is in "+words+".",
			"# The safe way is a YubiKey that never held smart card keys, or a newer one, with firmware 5.3 or later.",
			"# If you know the slot is empty, run port49 hwkey setup again with --slot-is-empty and the slot name added. "+
				"If you are wrong, the key in it is destroyed for good.")
	}
	if len(slots) == 1 && slots[0] == s.Touch {
		if next := nextFree(s.Touch, s.Holds); next != "" {
			out = append(out, fmt.Sprintf("# If slot %s is in use, run port49 hwkey setup with --touch-slot %s instead.", s.Touch, next))
		}
	}
	return out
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
