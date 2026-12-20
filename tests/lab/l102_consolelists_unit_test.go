//go:build lab

package lab

import (
	"strings"
	"testing"
	"time"
)

// The counter, on made-up records: break-glass on the console, the port49 user's control, a record with no user, a decision
// for break-glass, and another device's records, which never count.
func TestL102CountAccounting(t *testing.T) {
	rec := func(event, device, user, rem, port string) map[string]any {
		return map[string]any{"event": event, "device": map[string]any{"name": device}, "session": map[string]any{"username": user, "rem_addr": rem, "port": port}}
	}
	records := []map[string]any{
		rec("account", "xe1", "breakglass", "async", "tty0"),
		rec("account", "xe1", "breakglass", "async", "tty0"),
		rec("account", "xe1", "alice03", "172.100.100.1", "tty2"),
		rec("account", "xe1", "", "", ""),
		rec("authorize_command", "xe1", "alice03", "172.100.100.1", "tty2"),
		rec("account", "leaf1", "breakglass", "async", "tty0"),
		rec("authorize_command", "leaf1", "breakglass", "async", "tty0"),
		{"event": "account"},
	}
	a := l102CountAccounting(records, "xe1", "breakglass", "alice03")
	if a.Total != 4 || a.BreakGlass != 2 || a.Control != 1 || a.Decisions != 0 || len(a.Who) != 3 || len(a.From) != 1 || !a.Measured() {
		t.Errorf("%+v", a)
	}
	words := l102AcctWords(a)
	for _, want := range []string{"Of 4 accounting records from the router in that time, 2 name break-glass", `(from: rem_addr "async" port "tty0")`, "and 1 the port49 user", `user "" rem_addr "" port ""`} {
		if !strings.Contains(words, want) {
			t.Errorf("no %q in %q", want, words)
		}
	}
	// A decision for break-glass is counted apart, and is what makes the row unintended.
	if d := l102CountAccounting(append(records, rec("authorize_command", "xe1", "breakglass", "async", "tty0")), "xe1", "breakglass", "alice03"); d.Decisions != 1 || d.Total != 4 {
		t.Errorf("%+v", d)
	}
	// Break-glass at zero beside the control's record is a measured zero; nothing at all from the router is not.
	zero := l102CountAccounting(records[2:3], "xe1", "breakglass", "alice03")
	if !zero.Measured() || zero.BreakGlass != 0 || !strings.Contains(l102AcctWords(zero), "Of 1 accounting records from the router in that time, 0 name break-glass") {
		t.Errorf("%+v: %s", zero, l102AcctWords(zero))
	}
	none := l102CountAccounting(records[5:], "xe1", "breakglass", "alice03")
	if none.Measured() || !strings.Contains(l102AcctWords(none), "Accounting: NOT MEASURED") {
		t.Errorf("%+v: %s", none, l102AcctWords(none))
	}
}

// The row says what happened in the order it happened, and names only what nobody intended.
func TestL102ListsRow(t *testing.T) {
	in := func(level int) l98Step { return l98Step{Result: "in", Level: level} }
	good := l102Lists{PortUser: "in", Before: "refused", OnWho: "a port49 user over SSH", OnLines: 39, OnShown: "all", Warnings: 0,
		OnWrong: l98Step{Result: "refused"}, OnConsole: in(15), Typed: 4, AcctWait: 10 * time.Second,
		Acct:     l102Acct{Total: 6, BreakGlass: 5, Control: 1, From: []string{`rem_addr "async" port "tty0"`}, Who: []string{`user "breakglass" rem_addr "async" port "tty0"`, `user "alice03" rem_addr "172.100.100.1" port "tty2"`}},
		OffLines: 12, OffGone: "all", AfterUp: l98Step{Result: "refused"}, AfterStop: in(15)}
	how, un := l102ListsRow(good)
	if len(un) != 0 {
		t.Errorf("the expected run was called unintended: %v", un)
	}
	for _, want := range []string{"break-glass on the console: refused", "39 lines, 0 refused", "break-glass in at level 15",
		"read 10s after the last command", "Of 6 accounting records from the router in that time, 5 name break-glass", `(from: rem_addr "async" port "tty0")`, "and 1 the port49 user", "Decisions recorded for break-glass: 0", "12 typed, 0 refused", "with port49d up refused, with port49d stopped in at level 15"} {
		if !strings.Contains(how, want) {
			t.Errorf("no %q in %q", want, how)
		}
	}
	for name, change := range map[string]func(*l102Lists){
		"break-glass got in on the console with the lines off and port49d up":         func(r *l102Lists) { r.Before = "config" },
		"a line was refused while the lists were turned on":                           func(r *l102Lists) { r.OnRefused, r.OnFirst = 1, "line con 0" },
		"a wrong password got in on the console with the lines on":                    func(r *l102Lists) { r.OnWrong = in(1) },
		"break-glass did not get level 15 on the console with the lines on":           func(r *l102Lists) { r.OnConsole = in(1) },
		"port49 was asked to decide for break-glass on the console with the lines on": func(r *l102Lists) { r.Acct.Decisions = 2 },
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
	old := l102AcctWait
	l102AcctWait = 10 * time.Millisecond
	t.Cleanup(func() { l102AcctWait = old })
	// The fake router sends no accounting, so the records are made up: four of break-glass from the console, one with no user
	// name, and one of another user as the control's stand-in.
	oldRecords := l102Records
	l102Records = func(v *l98Env, _ int64) []map[string]any {
		rec := func(user, rem, port string) map[string]any {
			return map[string]any{"event": "account", "device": map[string]any{"name": v.node}, "session": map[string]any{"username": user, "rem_addr": rem, "port": port}}
		}
		return []map[string]any{rec(breakglassUser, "async", "tty0"), rec(breakglassUser, "async", "tty0"), rec(breakglassUser, "async", "tty0"),
			rec(breakglassUser, "async", "tty0"), rec("", "async", "tty0"), rec("somebody", "192.0.2.1", "tty2")}
	}
	t.Cleanup(func() { l102Records = oldRecords })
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
		"a wrong password refused, break-glass in at level 15", "Break-glass typed 4 commands there, and the port49 user one `show` over SSH as a control",
		"records were read 0s after the last command", "Of 6 accounting records from the router in that time, 4 name break-glass", `(from: rem_addr "async" port "tty0")`,
		`user "" rem_addr "async" port "tty0"`, "Decisions recorded for break-glass: 0",
		"12 typed, 0 refused; the twelve lines gone and the shipped file still whole: all",
		"with port49d up refused, with port49d stopped in at level 15"} {
		if !strings.Contains(short, want) {
			t.Errorf("In short lacks %q", want)
		}
	}
	if strings.Contains(short, "UNEXPECTED") || strings.Contains(short, "NOT MEASURED") {
		t.Errorf("the fake run was called unintended or unmeasured: %s", short)
	}
}
