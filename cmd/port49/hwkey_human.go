package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/hwkeysetup"
	"github.com/blanketfish/port49/internal/printsafe"
	"github.com/blanketfish/port49/internal/termstyle"
)

// styleOf is how a stream is written: a var so a test says it is a terminal.
var styleOf = func(w io.Writer) termstyle.Style { return termstyle.New(w, os.Getenv) }

// hwHead is what `port49 hwkey status` and `setup` open with, at a terminal: which key was found, and where
// the roots that check it came from.
type hwHead struct{ Model, Roots string }

// humanEntry is one line of the person's report: a plain name, and the checks (by id, as --json names them)
// that make it up. A line is good when every check it holds that was made is good.
type humanEntry struct {
	ids   []string
	title func(slot, touch string, held map[string]hwkeysetup.Check) string
}

func fixed(s string) func(string, string, map[string]hwkeysetup.Check) string {
	return func(string, string, map[string]hwkeysetup.Check) string { return s }
}

var humanEntries = []humanEntry{
	{[]string{hwkeysetup.CheckSessionSlot}, func(slot, _ string, _ map[string]hwkeysetup.Check) string {
		return "sign-in key (slot " + slot + ")"
	}},
	{[]string{hwkeysetup.CheckTouchSlot}, func(_, touch string, _ map[string]hwkeysetup.Check) string {
		return "touch key (slot " + touch + ")"
	}},
	{[]string{hwkeysetup.CheckAttestationRoots}, fixed("Yubico's certificates found")},
	{[]string{hwkeysetup.CheckSessionAttested, hwkeysetup.CheckTouchAttested}, fixed("genuine YubiKey")},
	{[]string{hwkeysetup.CheckTouchPolicy}, fixed("touch key asks for a touch every time")},
	{[]string{hwkeysetup.CheckSameToken}, fixed("both keys on one YubiKey")},
	{[]string{hwkeysetup.CheckConfigIssuedKey, hwkeysetup.CheckConfigTouchKey}, fixed("config file")},
	{[]string{hwkeysetup.CheckIssuedCertificate, hwkeysetup.CheckCertificateExpiry}, certificateTitle},
	{[]string{hwkeysetup.CheckAgent}, agentTitle},
}

func certificateTitle(_, _ string, held map[string]hwkeysetup.Check) string {
	exp := held[hwkeysetup.CheckCertificateExpiry]
	switch {
	case !exp.OK || !held[hwkeysetup.CheckIssuedCertificate].OK:
		return "your certificate"
	case exp.Why == "" || strings.HasPrefix(exp.Why, "no certificate"):
		return "not signed in yet"
	}
	if left, err := time.ParseDuration(strings.TrimPrefix(exp.Why, "expires in ")); err == nil {
		return "signed in, certificate expires in " + humanDuration(left)
	}
	return "signed in, certificate " + exp.Why
}

func agentTitle(_, _ string, held map[string]hwkeysetup.Check) string {
	c := held[hwkeysetup.CheckAgent]
	switch {
	case c.OK && strings.HasPrefix(c.Why, "no agent"):
		return "no agent running"
	case c.OK:
		return "agent running"
	}
	return "agent running, touch key"
}

// humanDuration is d as a person reads it: 11h 55m, 12h, 5m.
func humanDuration(d time.Duration) string {
	d = d.Round(time.Minute)
	days, h, m := int(d/(24*time.Hour)), int(d/time.Hour)%24, int(d/time.Minute)%60
	var parts []string
	for _, p := range []struct {
		n    int
		unit string
	}{{days, "d"}, {h, "h"}, {m, "m"}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf("%d%s", p.n, p.unit))
		}
	}
	if len(parts) == 0 {
		return "under a minute"
	}
	return strings.Join(parts, " ")
}

// whatToDo is the line under a failed check: its reason, and a way forward when the reason has none.
func whatToDo(id, why string) string {
	why = strings.TrimSuffix(strings.TrimSpace(why), ".")
	switch {
	case id == hwkeysetup.CheckSessionSlot || id == hwkeysetup.CheckTouchSlot:
		return why + ". Run `port49 hwkey setup`: it prints the commands that make it."
	case strings.Contains(why, "`port49 "):
		return why + "."
	}
	return why + ". Run `port49 hwkey setup` to fix it."
}

// humanReport is the head and the lines of r for a person at a terminal. A check that was not made because an
// earlier one failed is not a line of its own: the last line names them, dim.
func humanReport(st termstyle.Style, r hwkeysetup.Report, slot string, head hwHead) []string {
	var out []string
	if head.Model != "" {
		out = append(out, "Security key: "+printsafe.Line(head.Model, 128))
	}
	if head.Roots != "" {
		out = append(out, "Roots: "+printsafe.Line(head.Roots, 256))
	}
	byName := map[string]hwkeysetup.Check{}
	for _, c := range r.Checks {
		byName[c.Name] = c
	}
	var folded []string
	for _, e := range humanEntries {
		var made []hwkeysetup.Check
		for _, id := range e.ids {
			if c, ok := byName[id]; ok {
				made = append(made, c)
			}
		}
		if len(made) == 0 {
			continue
		}
		var bad *hwkeysetup.Check
		onlyNotChecked := true
		for i := range made {
			if made[i].OK {
				continue
			}
			if !strings.HasPrefix(made[i].Why, "not checked") {
				onlyNotChecked = false
				if bad == nil {
					bad = &made[i]
				}
			}
		}
		title := e.title(slot, cmpOr(r.TouchKeySlot, "9c"), byName)
		anyBad := false
		for _, c := range made {
			anyBad = anyBad || !c.OK
		}
		switch {
		case bad != nil:
			out = append(out, st.Bad()+" "+title, "    "+whatToDo(bad.Name, bad.Why))
		case anyBad && onlyNotChecked:
			folded = append(folded, title)
		default:
			out = append(out, st.Good()+" "+title)
		}
	}
	if len(folded) > 0 {
		out = append(out, st.Dim("Not checked, because of the failure above: "+strings.Join(folded, ", ")+"."))
	}
	return out
}
