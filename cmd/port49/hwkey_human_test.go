package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/hwkeysetup"
	"github.com/blanketfish/port49/internal/pivattest"
	"github.com/blanketfish/port49/internal/termstyle"
)

// At a terminal, `port49 hwkey status` and `setup` say it in a person's words: a head, one line per
// check with a plain name, a mark for good and bad, one line of what to do under a failure, the
// checks that could not be made folded into one dim line, and an ending. Anywhere else the lines keep
// the check ids, so a script or the lab harness reads what it always did. --json is untouched.

var (
	plainTerminal = termstyle.Style{Terminal: true, UTF8: true}
	colorTerminal = termstyle.Style{Terminal: true, Color: true, UTF8: true}
	asciiTerminal = termstyle.Style{Terminal: true}
)

func allOK() hwkeysetup.Report {
	var r hwkeysetup.Report
	for _, n := range hwkeysetup.CheckNames {
		r.Checks = append(r.Checks, hwkeysetup.Check{Name: n, OK: true})
	}
	return finishReport(r)
}

func with(r hwkeysetup.Report, name, why string, ok bool) hwkeysetup.Report {
	for i := range r.Checks {
		if r.Checks[i].Name == name {
			r.Checks[i].OK, r.Checks[i].Why = ok, why
		}
	}
	return finishReport(r)
}

var head = hwHead{Model: "YubiKey 5C", Roots: "from broker broker.example:8443"}

func TestAReadyKeyIsSaidInAPersonsWords(t *testing.T) {
	r := with(allOK(), "issued_certificate", "", true)
	r = with(r, "certificate_expiry", "expires in 11h55m0s", true)
	r = with(r, "agent", "touch_key: true", true)
	got := strings.Join(humanReport(plainTerminal, r, "9a", head), "\n")
	want := `Security key: YubiKey 5C
Roots: from broker broker.example:8443
✓ sign-in key (slot 9a)
✓ touch key (slot 9c)
✓ Yubico's certificates found
✓ genuine YubiKey
✓ touch key asks for a touch every time
✓ both keys on one YubiKey
✓ config file
✓ signed in, certificate expires in 11h 55m
✓ agent running`
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestNoCertificateAndNoAgentAreSaidPlainly(t *testing.T) {
	r := with(allOK(), "issued_certificate", "no certificate yet", true)
	r = with(r, "certificate_expiry", "no certificate yet", true)
	r = with(r, "agent", "no agent running", true)
	got := strings.Join(humanReport(plainTerminal, r, "9a", head), "\n")
	if !strings.Contains(got, "✓ not signed in yet\n") || !strings.HasSuffix(got, "✓ no agent running") {
		t.Fatalf("%s", got)
	}
}

// A failure says what to do on the next line, and the checks it kept from being made are folded into
// one dim line, not listed as failures of their own.
func TestAFailureSaysWhatToDoAndFoldsWhatWasNotChecked(t *testing.T) {
	r := with(allOK(), "touch_slot", "slot 9c holds no key libykcs11 lists", false)
	for _, n := range []string{"session_attested", "touch_attested", "touch_policy", "same_token"} {
		r = with(r, n, "not checked: a key is missing", false)
	}
	got := strings.Join(humanReport(plainTerminal, r, "9a", head), "\n")
	want := `Security key: YubiKey 5C
Roots: from broker broker.example:8443
✓ sign-in key (slot 9a)
✗ touch key (slot 9c)
    slot 9c holds no key libykcs11 lists. Run ` + "`port49 hwkey setup`" + `: it prints the commands that make it.
✓ Yubico's certificates found
✓ config file
✓ not signed in yet
✓ no agent running
Not checked, because of the failure above: genuine YubiKey, touch key asks for a touch every time, both keys on one YubiKey.`
	r2 := strings.Replace(got, "✓ not signed in yet\n✓ no agent running\n", "", 1)
	_ = r2
	if !strings.Contains(got, "✗ touch key (slot 9c)\n    slot 9c holds no key libykcs11 lists. Run `port49 hwkey setup`: it prints the commands that make it.\n") ||
		strings.Contains(got, "✗ genuine") || strings.Contains(got, "✗ both keys") {
		t.Fatalf("got:\n%s\nwant like:\n%s", got, want)
	}
	if !strings.HasSuffix(got, "Not checked, because of the failure above: genuine YubiKey, touch key asks for a touch every time, both keys on one YubiKey.") {
		t.Fatalf("the fold: %s", got)
	}
}

func TestMarksAndColors(t *testing.T) {
	r := with(allOK(), "touch_policy", "the touch key must be made with touch policy always", false)
	colored := strings.Join(humanReport(colorTerminal, r, "9a", head), "\n")
	if !strings.Contains(colored, "\x1b[32m✓\x1b[0m sign-in key (slot 9a)") ||
		!strings.Contains(colored, "\x1b[1m\x1b[31m✗\x1b[0m\x1b[0m touch key asks for a touch every time") {
		t.Fatalf("%q", colored)
	}
	// The same words with no escape when color is off, and a word for the mark when the locale is not UTF-8.
	plain := strings.Join(humanReport(plainTerminal, r, "9a", head), "\n")
	if strings.Contains(plain, "\x1b") || !strings.Contains(plain, "✗ touch key asks for a touch every time") {
		t.Fatalf("%q", plain)
	}
	ascii := strings.Join(humanReport(asciiTerminal, r, "9a", head), "\n")
	if strings.Contains(ascii, "✓") || strings.Contains(ascii, "✗") || !strings.Contains(ascii, "ok sign-in key (slot 9a)") ||
		!strings.Contains(ascii, "FAIL touch key asks for a touch every time") {
		t.Fatalf("%q", ascii)
	}
}

// Through the command: at a terminal the person's words, with the module path left out and no serial; at
// a pipe the old lines; --json the same JSON as ever.
func TestStatusAtATerminalAndAtAPipe(t *testing.T) {
	l := newHWLab(t, pivattest.TouchAlways)
	l.statusReady("")
	var piped, json string
	{
		code, out, _ := hwRun("status", "--roots", l.roots())
		if code != 0 || !strings.Contains(out, "ok    session_slot\n") || !strings.HasSuffix(out, "ready\n") || !strings.Contains(out, "module: ") {
			t.Fatalf("a pipe: exit %d\n%s", code, out)
		}
		piped = out
		_, json, _ = hwRun("status", "--roots", l.roots(), "--json")
	}
	saved := styleOf
	t.Cleanup(func() { styleOf = saved })
	styleOf = func(io.Writer) termstyle.Style { return plainTerminal }
	code, out, errb := hwRun("status", "--roots", l.roots())
	if code != 0 || errb != "" || !strings.HasPrefix(out, "Security key: YubiKey 5C\nRoots: --roots ") ||
		!strings.Contains(out, "✓ sign-in key (slot 9a)\n") || !strings.HasSuffix(out, "Ready.\n") ||
		strings.Contains(out, "module:") || strings.Contains(out, l.module) || strings.Contains(out, "session_slot") {
		t.Fatalf("a terminal: exit %d\n%s%s", code, out, errb)
	}
	noSerial(t, out)
	_, json2, _ := hwRun("status", "--roots", l.roots(), "--json")
	if json2 != json || !strings.Contains(json, `"session_slot"`) {
		t.Fatalf("--json changed at a terminal:\n%s\n%s", json, json2)
	}
	_ = piped
	// Not ready at a terminal: what to do next.
	l.writeConfig("broker: https://b.example:8443\n")
	code, out, _ = hwRun("status", "--roots", l.roots())
	if code != 1 || !strings.Contains(out, "✗ config file\n") || !strings.HasSuffix(out, "Not ready: run `port49 hwkey setup`.\n") {
		t.Fatalf("not ready: exit %d\n%s", code, out)
	}
}

var _ = bytes.NewBuffer
var _ = time.Now

// The touch line is bold yellow at a terminal with color, plain elsewhere, and is the last thing on the
// screen until the touch is made or refused: nothing is printed between.
func TestTheTouchLineIsBoldYellowAndTheLastThingPrinted(t *testing.T) {
	for name, c := range map[string]struct {
		style termstyle.Style
		want  string
	}{
		"color":    {colorTerminal, "\x1b[1m\x1b[33mport49: touch your key now\x1b[0m\x1b[0m\n"},
		"no color": {plainTerminal, "port49: touch your key now\n"},
		"a pipe":   {termstyle.Style{}, "port49: touch your key now\n"},
	} {
		t.Run(name, func(t *testing.T) {
			saved := styleOf
			t.Cleanup(func() { styleOf = saved })
			styleOf = func(io.Writer) termstyle.Style { return c.style }
			w := newTouchWorld(t, pivattest.TouchAlways)
			tb := newTouchBroker(t, w, false)
			typingInto(t, w, "", fakePassword, fakeCode)
			var stderr lockedBuffer
			sf := touchFlags(tb.signInBroker)
			ts, err := newTouchSigner(sf, w.session, w.config(true), &stderr)
			if err != nil {
				t.Fatal(err)
			}
			sf.touch = ts
			var atTouch string
			w.touch.OnSign(func() error { atTouch = stderr.String(); return nil })
			if _, err := directorySignIn(context.Background(), sf, tb.pool, nil, fakeCSRFunc, io.Discard, &stderr); err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(atTouch, c.want) {
				t.Fatalf("at the touch the screen ended with %q, want %q", atTouch, c.want)
			}
		})
	}
}
