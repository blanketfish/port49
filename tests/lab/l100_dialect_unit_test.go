//go:build lab

package lab

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// XR's prompts start with the card, not the node: `RP/0/RP0/CPU0:xrd1#`. L98's matcher wants the node first and would let
// every wait time out; L100's finds the prompt, in exec mode and in configuration mode.
func TestTheXRPromptIsFound(t *testing.T) {
	seg := "show running-config aaa\r\nTue Dec 19 03:30:00.123 UTC\r\naaa group server tacacs+ port49\r\n!\r\nRP/0/RP0/CPU0:xrd1#"
	said, prompt, ok := l100XRPromptOf(seg, "xrd1")
	if !ok || prompt != "RP/0/RP0/CPU0:xrd1#" || !strings.Contains(said, "aaa group server") {
		t.Fatalf("%q %q %v", said, prompt, ok)
	}
	if _, _, ok := l98PromptOf(seg, "xrd1"); ok {
		t.Fatal("L98's matcher is expected not to read XR's prompt: if it does, this hook is not needed")
	}
	cfg := "hostname xrd1\r\nRP/0/RP0/CPU0:xrd1(config)#"
	if _, p, ok := l100XRPromptOf(cfg, "xrd1"); !ok || p != "RP/0/RP0/CPU0:xrd1(config)#" {
		t.Fatalf("configuration mode: %q %v", p, ok)
	}
	// The answer is not over until the last line is a prompt of this node: another node's prompt, and text, are not.
	for _, bad := range []string{"line\r\nRP/0/RP0/CPU0:other1#", "line\r\nsome words", "only one line"} {
		if _, _, ok := l100XRPromptOf(bad, "xrd1"); ok {
			t.Errorf("%q read as a prompt", bad)
		}
	}
}

// A refused commit is a refusal: L98's classifier reads it as accepted, so a failed control cell C would pass.
func TestAFailedXRCommitIsRefused(t *testing.T) {
	failed := "% Failed to commit one or more configuration items during a pseudo-atomic operation. All changes made have been reverted. " +
		"Please issue 'show configuration failed [inheritance]' from this session to view the errors"
	if l98Classify(failed) != "accepted" {
		t.Fatal("L98's classifier is expected to read a failed commit as accepted: if it does not, this hook is not needed")
	}
	if got := l100Classify("xr")(failed); got != "refused" {
		t.Fatalf("a failed commit: %q", got)
	}
	for _, ok := range []string{"", "Tue Dec 19 03:30:00.123 UTC", "!! SECURITY WARNING: some line the device printed for a line it took"} {
		if got := l100Classify("xr")(ok); got != "accepted" {
			t.Errorf("%q: %q", ok, got)
		}
	}
	if got := l100Classify("xr")("% Invalid input detected at '^' marker."); got != "refused" {
		t.Errorf("invalid input: %q", got)
	}
	if got := l100Classify("xr")("% Authorization failed"); got != "refused" {
		t.Errorf("authorization: %q", got)
	}
}

// NX-OS may ask yes or no at a line (a belief to measure): that is a third result, so the harness neither hangs nor answers
// by chance with the next line.
func TestNXOSAskingSomethingIsAThirdResult(t *testing.T) {
	for _, asked := range []string{
		"Do you want to continue? (yes/no) [n]",
		"Continue? [y/n]",
		"Proceed with the change (y/n)? [n]",
	} {
		if got := l100Classify("nxos")(asked); got != "asked" {
			t.Errorf("%q: %q", asked, got)
		}
	}
	if got := l100Classify("nxos")("% Invalid command at '^' marker."); got != "refused" {
		t.Errorf("invalid command: %q", got)
	}
	if got := l100Classify("nxos")("% Permission denied for the role"); got != "refused" {
		t.Errorf("permission: %q", got)
	}
	if got := l100Classify("nxos")(""); got != "accepted" {
		t.Errorf("nothing said: %q", got)
	}
}

// The hooks on l98Env: nil is L98's own behaviour, set is the platform's.
func TestTheL98HooksDefaultToL98AndTakeAPlatformsOwn(t *testing.T) {
	xe := &l98Env{node: "xe1"}
	if xe.classifyLine("% Invalid input detected") != "refused" || xe.classifyLine("fine") != "accepted" {
		t.Fatal("default grading changed")
	}
	xr := &l98Env{node: "xrd1", promptOf: l100XRPromptOf, classify: l100Classify("xr")}
	if xe.promptOf != nil || xr.promptOf == nil {
		t.Fatal("the prompt hook is set for XR alone")
	}
	if xr.classifyLine("% Failed to commit one or more configuration items") != "refused" {
		t.Fatal("XR failed commit not refused")
	}
}

// waitPrompt reads an XR answer once the hook is set, and times out on it without: the reason the hook exists.
func TestWaitPromptReadsXRWithTheHookAndNotWithout(t *testing.T) {
	out := &syncBuf{}
	_, _ = out.Write([]byte("show running-config aaa\r\naaa group server tacacs+ port49\r\nRP/0/RP0/CPU0:xrd1#"))
	c := &cliConn{out: out}
	v := &l98Env{l88Env: &l88Env{n: newL88Note(platform{name: "cisco_xrd"}, "tcp")}, node: "xrd1", promptOf: l100XRPromptOf}
	said, prompt, ok := v.waitPrompt(c, 0, time.Second)
	if !ok || prompt != "RP/0/RP0/CPU0:xrd1#" || !strings.Contains(said, "aaa group server") {
		t.Fatalf("with the hook: %q %q %v", said, prompt, ok)
	}
	v.promptOf = nil
	if _, _, ok := v.waitPrompt(c, 0, 300*time.Millisecond); ok {
		t.Fatal("L98's matcher read XR's prompt: the hook is not needed")
	}
}

// Device output holds secrets in the forms XR and NX-OS print them. The samples are made now, with random values, so that no
// secret-looking literal sits in the source; every one must be gone after l100Redact.
func TestL100RedactsEverySecretFormXRAndNXOSPrint(t *testing.T) {
	rnd := func(n int) string {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(b)
	}
	type sample struct{ line, secret string }
	var cases []sample
	add := func(format, secret string) {
		cases = append(cases, sample{strings.Replace(format, "@", secret, 1), secret})
	}
	add(" secret 10 @", "$6$"+rnd(6)+"$"+rnd(20))
	add(" secret 5 @", "$1$"+rnd(4)+"$"+rnd(12))
	add(" key 7 @", rnd(12))
	add(" password 7 @", rnd(10))
	add("username u password 5 @ role network-admin", "$5$"+rnd(5)+"$"+rnd(20))
	add("tacacs-server host 10.0.0.1 key 7 @", rnd(12))
	add(" key 0 @", rnd(6))
	add(" key 6 @", rnd(14))
	add("username x secret @", "$8$"+rnd(10))
	for _, c := range cases {
		out := l100Redact(c.line)
		if strings.Contains(out, c.secret) {
			t.Errorf("a secret survived: %q -> %q", c.line, out)
		}
	}
}

// Output with no secret passes through unchanged: a redaction that rewrites a prompt or a refusal would hide what the cell
// is there to see.
func TestL100RedactLeavesOrdinaryOutputAlone(t *testing.T) {
	for _, in := range []string{
		"% Failed to commit one or more configuration items during a pseudo-atomic operation.",
		"RP/0/RP0/CPU0:xrd1(config)#",
		"aaa authentication login default group port49 local",
		"show configuration failed",
	} {
		if out := l100Redact(in); out != in {
			t.Errorf("%q was changed to %q", in, out)
		}
	}
}

// XRd's own refusal of a command (measured in QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md) is a refusal: port49 gets
// no record of it, and a grading that reads it as accepted would count a locked-out session as working.
func TestXRsOwnRefusalOfACommandIsRefused(t *testing.T) {
	said := "% This command is not authorized"
	if l98Classify(said) != "accepted" {
		t.Fatal("L98's classifier is expected to read these words as accepted: if it does not, the mark is not needed")
	}
	if got := l100Classify("xr")(said); got != "refused" {
		t.Fatalf("%q: %q", said, got)
	}
}

// XR asks (yes/no/cancel) when a session leaves configuration mode with lines uncommitted; that is a question, never a line
// that was taken, and the harness never answers it yes.
func TestXRAskingYesNoCancelIsAsked(t *testing.T) {
	said := "Uncommitted changes found, commit them before exiting(yes/no/cancel)? [cancel]:"
	if got := l100Classify("xr")(said); got != "asked" {
		t.Fatalf("%q: %q", said, got)
	}
}

// L96's console helpers find a prompt by the node's name after a space or at the line's start; XR's prompt has the card and a
// colon before it (`RP/0/RP0/CPU0:xrd1#`), so a console login would never be seen as arrived. The same helpers must still
// refuse another node's name.
func TestTheConsoleHelpersFindAnXRPrompt(t *testing.T) {
	if got := l96LastPrompt("xrd1", "x\nRP/0/RP0/CPU0:xrd1#"); got != "#" {
		t.Errorf("an XR exec prompt: %q", got)
	}
	if got := l96LastPrompt("xrd1", "RP/0/RP0/CPU0:xrd1(config)#"); got != "#" {
		t.Errorf("an XR config prompt: %q", got)
	}
	if got := l96EndKind("xrd1", "Username:"); got != "login" {
		t.Errorf("XR's login prompt: %q", got)
	}
	if got := l96LastPrompt("xrd1", "RP/0/RP0/CPU0:xrd10#"); got != "" {
		t.Errorf("another node: %q", got)
	}
	if got := l96LastPrompt("xrd1", "RP/0/RP0/CPU0:myxrd1#"); got != "" {
		t.Errorf("a longer name: %q", got)
	}
	// Only the whole card counts before the colon, so L96 and L98 read nothing differently: any other colon is not a prompt.
	if got := l96LastPrompt("xrd1", "something:xrd1#"); got != "" {
		t.Errorf("a colon after anything but the card: %q", got)
	}
}
