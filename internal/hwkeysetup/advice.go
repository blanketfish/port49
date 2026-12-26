package hwkeysetup

import "fmt"

// Advice is the ykman commands that fix what Report found wrong, empty when it
// is ready. ykman, not port49, asks for the PIV management key, so no line
// names one; none names a serial, PIN or PUK. sessionSlot is 9a, or 9e for a
// site that keeps the session key there.
//
// The steps are in the order that works on a new key: for each missing slot,
// the key (`keys generate`, which writes the public key file), then its
// certificate (`certificates generate`, which reads that file), 9a then 9c. A
// slot libykcs11 shows as empty may hold a key with no certificate (unmeasured:
// L91 cell c), and generating over a key replaces it, so that case is a short
// remark after the steps, not their lead. Comments are whole lines, never
// trailing, since a shell that does not take comments at its prompt (zsh by
// default) fails a pasted line that has one.
func Advice(r Report, sessionSlot string) []string {
	if r.Ready {
		return nil
	}
	if sessionSlot == "" {
		sessionSlot = "9a"
	}
	var out []string
	gen := func(slot, touch string) {
		out = append(out, fmt.Sprintf("ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy %s %s port49-%s.pub.pem",
			touch, slot, slot))
	}
	cert := func(slot string) {
		out = append(out, fmt.Sprintf("ykman piv certificates generate --subject \"CN=port49 %s\" %s port49-%s.pub.pem", slot, slot, slot))
	}
	missingSession, missingTouch := r.Failed(CheckSessionSlot), r.Failed(CheckTouchSlot)
	wrongPolicy := !missingTouch && r.Failed(CheckTouchPolicy)
	if !missingSession && !missingTouch && !wrongPolicy {
		return nil
	}
	out = append(out, "# Make each key, then its certificate. Each keys generate line replaces any key already in that slot.")
	if missingSession {
		out = append(out, fmt.Sprintf("# %s is who you are, used all day.", sessionSlot))
		gen(sessionSlot, "NEVER")
		cert(sessionSlot)
	}
	switch {
	case missingTouch:
		out = append(out, "# 9c is that you are there now. Its last line needs a touch: touch the key when it blinks.")
		gen("9c", "ALWAYS")
		cert("9c")
	case wrongPolicy:
		out = append(out, "# 9c was not made to need a touch each time, and this replaces its key. Its last line needs a touch: "+
			"touch the key when it blinks.")
		gen("9c", "ALWAYS")
		cert("9c")
	}
	// A slot that already holds a key whose certificate is missing needs only its certificate line, with
	// the public key that ykman exports.
	out = append(out, "# If a slot already holds a key (`ykman piv info` shows it), do not run its keys generate line: run "+
		"`ykman piv keys export SLOT port49-SLOT.pub.pem` (SLOT is 9a or 9c) and then only its certificates generate line.",
		"Then run `port49 hwkey setup` again.")
	return out
}
