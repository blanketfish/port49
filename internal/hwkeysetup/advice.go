package hwkeysetup

import (
	"fmt"
	"strings"
)

// Slots is what Advice is told about the slots: which two it is working on, which hold a key libykcs11
// lists, and which the person said are empty.
type Slots struct {
	// Session is 9a, or 9e for a site that keeps the session key there. Touch is 9c, or 82 to 95.
	Session, Touch string
	// Holds is the slots where libykcs11 lists a key, in the slots that were opened. A slot not in it
	// shows nothing, which is not the same as empty: a key made with no certificate in it may not be listed
	// (unmeasured: L91 cell c).
	Holds map[string]bool
	// Said is the slots the person said are empty (--slot-is-empty), after looking with `ykman piv info`.
	Said map[string]bool
	// Empty is the slots port49 itself found empty: the module listed their objects cleanly and showed none, on a
	// firmware and library that list every key (ListsEveryKey). A listing that failed is never in it.
	Empty map[string]bool
}

// Advice is the ykman commands that fix what Report found wrong, empty when it is ready. ykman, not
// port49, asks for the PIV management key, so no line names one; none names a serial, PIN or PUK.
//
// A `ykman piv keys generate` line replaces any key already in its slot, so one is printed only for a
// slot that libykcs11 lists no key in AND that is known empty: port49 saw it so on a firmware and library
// that list every key (Empty), or the person said so after looking with `ykman piv info` (Said). On an older
// firmware or library a slot that shows nothing may still hold a key, so the advice says to look first and
// what to look for. A slot that holds a key port49 cannot use
// is never touched: the advice names another slot. The steps run in the order that works on a new key: the
// key (`keys generate`, which writes the public key file), then its certificate (`certificates generate`,
// which reads that file). Comments are whole lines, never trailing, since a shell that does not take
// comments at its prompt (zsh by default) fails a pasted line that has one.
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
	// A slot with a key listed that port49 cannot use is left alone, whether or not it opened.
	sessionBad := s.Holds[s.Session] && (sessionMissing || r.failedForReal(CheckSessionAttested))
	touchBad := s.Holds[s.Touch] && (touchMissing || r.failedForReal(CheckTouchAttested) || r.failedForReal(CheckTouchPolicy))
	if !sessionMissing && !touchMissing && !sessionBad && !touchBad {
		return nil
	}

	var out, steps, unsure []string
	generate := func(slot, why, touch string) {
		steps = append(steps, why,
			fmt.Sprintf("ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy %s %s port49-%s.pub.pem", touch, slot, slot),
			fmt.Sprintf("ykman piv certificates generate --subject \"CN=port49 %s\" %s port49-%s.pub.pem", slot, slot, slot))
	}
	var rerun []string // the flags of the command to run next
	if s.Touch != "9c" {
		rerun = append(rerun, "--touch-slot "+s.Touch)
	}
	if s.Session != "9a" {
		rerun = append(rerun, "--session-slot "+s.Session)
	}

	// A slot libykcs11 lists no key in: its steps if the person said it is empty, else look first.
	if sessionMissing && !s.Holds[s.Session] {
		if s.Said[s.Session] || s.Empty[s.Session] {
			generate(s.Session, fmt.Sprintf("# Slot %s is who you are, used all day.", s.Session), "NEVER")
		} else {
			unsure = append(unsure, s.Session)
		}
	}
	if touchMissing && !s.Holds[s.Touch] {
		if s.Said[s.Touch] || s.Empty[s.Touch] {
			generate(s.Touch, fmt.Sprintf("# Slot %s is that you are there now. Its last line needs a touch: touch the key when it blinks.", s.Touch), "ALWAYS")
		} else {
			unsure = append(unsure, s.Touch)
		}
	}
	if len(steps) > 0 {
		out = append(out, "# Make each key, then its certificate. These slots are empty. If one holds a key after all, do not run its "+
			"keys generate line, which replaces the key.")
		out = append(out, steps...)
	}
	if len(unsure) > 0 {
		for _, sl := range unsure {
			out = append(out, fmt.Sprintf("# port49 sees no key in slot %s. It may be empty, or hold a key that has no certificate, which port49 cannot see.", sl))
		}
		out = append(out, "# Look before you make anything: run this, and find "+slotWords(unsure)+" in its output.", "ykman piv info",
			"# If a slot is listed (it shows a key or a certificate), it is in use: do not make a key there.",
			"# If a slot is not listed, it is empty. Then run this, which prints the commands that make its key:",
			"port49 hwkey setup "+strings.Join(append(append([]string{}, rerun...), "--slot-is-empty "+strings.Join(unsure, ",")), " "))
		if touchMissing && !s.Said[s.Touch] && !s.Empty[s.Touch] {
			if next := nextFree(s.Touch, s.Holds); next != "" {
				out = append(out, fmt.Sprintf("# If slot %s is in use, look at slot %s instead: run `port49 hwkey setup --touch-slot %s`.", s.Touch, next, next))
			}
		}
		if sessionMissing && !s.Said[s.Session] && !s.Empty[s.Session] {
			out = append(out, fmt.Sprintf("# If slot %[1]s shows a key but no certificate, keep the key: run `ykman piv keys export %[1]s port49-%[1]s.pub.pem`, "+
				"then only `ykman piv certificates generate --subject \"CN=port49 %[1]s\" %[1]s port49-%[1]s.pub.pem`.", s.Session))
		}
	}

	if touchMissing && s.Touch != "9c" && s.Holds["9c"] {
		out = append(out, "# Slot 9c holds a key. port49 does not touch it.")
	}

	// A key port49 cannot use stays as it is.
	if touchBad {
		out = append(out, fmt.Sprintf("# Slot %s holds a key port49 cannot use as the touch key (see above). port49 never replaces a key.", s.Touch))
		if next := nextFree(s.Touch, s.Holds); next != "" {
			out = append(out, fmt.Sprintf("# Keep it, and put the touch key in another slot: run `port49 hwkey setup --touch-slot %s`.", next))
		} else {
			out = append(out, "# Every slot port49 can use for the touch key (9c, 82 to 95) is in use. Run `ykman piv info` to see them, "+
				"free one you no longer need yourself, and run `port49 hwkey setup` again.")
		}
	}
	if sessionBad {
		why := "(see above)"
		for _, c := range r.Checks {
			if c.Name == CheckSessionAttested && strings.Contains(c.Why, "needs a touch each time") {
				why = "(it needs a touch each time it signs, and port49 signs with it all day)"
			}
		}
		out = append(out, fmt.Sprintf("# Slot %s holds a key port49 cannot use as the sign-in key %s. port49 never replaces a key.", s.Session, why))
		if other := map[string]string{"9a": "9e", "9e": "9a"}[s.Session]; s.Holds[other] {
			out = append(out, "# Its other place ("+other+") is in use too: free a slot you no longer need yourself, then run `port49 hwkey setup` again.")
		} else {
			out = append(out, fmt.Sprintf("# Slot %[1]s is its other place. Run this, and if slot %[1]s is not listed it is empty: "+
				"run `port49 hwkey setup --session-slot %[1]s --slot-is-empty %[1]s`.", other), "ykman piv info")
		}
	}
	if len(steps) > 0 {
		out = append(out, "Then run `port49 hwkey setup"+flagsOf(rerun)+"` again.")
	}
	return out
}

func flagsOf(f []string) string {
	if len(f) == 0 {
		return ""
	}
	return " " + strings.Join(f, " ")
}

func slotWords(slots []string) string {
	if len(slots) == 1 {
		return "slot " + slots[0]
	}
	return "slots " + strings.Join(slots, " and ")
}

// nextFree is the first slot in the touch-slot order, other than cur, that no key is listed in, or "".
func nextFree(cur string, holds map[string]bool) string {
	for _, s := range TouchSlots {
		if s != cur && !holds[s] {
			return s
		}
	}
	return ""
}
