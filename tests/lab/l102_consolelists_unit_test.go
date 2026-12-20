//go:build lab

package lab

import (
	"strings"
	"testing"
)

// The row says what happened in the order it happened, and names only what nobody intended.
func TestL102ListsRow(t *testing.T) {
	in := func(level int) l98Step { return l98Step{Result: "in", Level: level} }
	good := l102Lists{PortUser: "in", Before: "refused", OnWho: "a port49 user over SSH", OnLines: 39, OnShown: "all", Warnings: 0,
		OnWrong: l98Step{Result: "refused"}, OnConsole: in(15), Typed: 4, Accounting: 5, From: []string{`rem_addr "async" port "tty0"`},
		OffLines: 12, OffGone: "all", AfterUp: l98Step{Result: "refused"}, AfterStop: in(15)}
	how, un := l102ListsRow(good)
	if len(un) != 0 {
		t.Errorf("the expected run was called unintended: %v", un)
	}
	for _, want := range []string{"break-glass on the console: refused", "39 lines, 0 refused", "break-glass in at level 15",
		"0 decisions and 5 accounting records", `rem_addr "async" port "tty0"`, "12 typed, 0 refused", "with port49d up refused, with port49d stopped in at level 15"} {
		if !strings.Contains(how, want) {
			t.Errorf("no %q in %q", want, how)
		}
	}
	for name, change := range map[string]func(*l102Lists){
		"break-glass got in on the console with the lines off and port49d up":         func(r *l102Lists) { r.Before = "config" },
		"a line was refused while the lists were turned on":                           func(r *l102Lists) { r.OnRefused, r.OnFirst = 1, "line con 0" },
		"a wrong password got in on the console with the lines on":                    func(r *l102Lists) { r.OnWrong = in(1) },
		"break-glass did not get level 15 on the console with the lines on":           func(r *l102Lists) { r.OnConsole = in(1) },
		"port49 was asked to decide for break-glass on the console with the lines on": func(r *l102Lists) { r.Decisions = 2 },
		"the lists were left on":                                                                  func(r *l102Lists) { r.OffLines = 0 },
		"a line that turns the lists off was refused":                                             func(r *l102Lists) { r.OffRefuse, r.OffFirst = 1, "exit" },
		"after turning off, the running config is not the shipped file's":                         func(r *l102Lists) { r.OffGone = "left" },
		"break-glass got in on the console with the lines off again and port49d up":               func(r *l102Lists) { r.AfterUp = in(15) },
		"with port49d stopped break-glass did not get level 15 on the console with the lines off": func(r *l102Lists) { r.AfterStop = in(1) },
	} {
		r := good
		change(&r)
		if _, un := l102ListsRow(r); len(un) != 1 || un[0] != name {
			t.Errorf("%s: %v", name, un)
		}
	}
	// A check that was not made is not a result: it is neither expected nor unintended.
	r := good
	r.AfterStop, r.Before = l98Step{Result: "unknown"}, "unknown"
	if _, un := l102ListsRow(r); len(un) != 0 {
		t.Errorf("an unread check was called unintended: %v", un)
	}
}

// Cell T on a fake router: the lists go on by a port49 user's paste of the whole file, the console takes break-glass, the
// file's own lines take them off again, and the running config is the shipped file's. The fake sends no accounting.
func TestL102FakePlaysTheConsoleLists(t *testing.T) {
	l98ShippedConsole(t)
	v, _ := fakeStopEnvBeforeTheNote(t, "iosxe")
	if err := v.writeConfig(); err != nil {
		t.Fatalf("config: %v", err)
	}
	v.runConsoleLists()
	o := v.cell("T")
	facts := strings.Join(v.n.facts, "\n")
	if o == nil || o.Missing != "" {
		t.Fatalf("cell T did not run: %+v\n%s", o, facts)
	}
	if len(v.n.facts) == 0 || !strings.HasPrefix(v.n.facts[0], "In short: ") {
		t.Fatalf("no In short line:\n%s", facts)
	}
	short := v.n.facts[0]
	t.Log(short)
	for _, want := range []string{"break-glass on the console: refused", "0 refused; the running config shows them: all",
		"a wrong password refused, break-glass in at level 15", "Break-glass typed 4 commands there; port49 recorded 0 decisions",
		"12 typed, 0 refused; the twelve lines gone and the shipped file still whole: all",
		"with port49d up refused, with port49d stopped in at level 15"} {
		if !strings.Contains(short, want) {
			t.Errorf("In short lacks %q", want)
		}
	}
	if strings.Contains(short, "UNEXPECTED") {
		t.Errorf("the fake run was called unintended: %s", short)
	}
}
