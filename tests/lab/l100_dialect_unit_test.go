//go:build lab

package lab

import (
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
