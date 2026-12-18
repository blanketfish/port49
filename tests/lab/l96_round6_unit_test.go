//go:build lab

package lab

import (
	"errors"
	"strings"
	"testing"
)

// 1: only a run whose sole missing piece is the console of an image that has none is a skip.
func TestL96RunResultSkipsOnlyForAMissingConsole(t *testing.T) {
	cases := []struct {
		name     string
		g        l96Grade
		console  bool
		skip, ko bool
	}{
		{"pass", l96Grade{Verdict: "PASS"}, true, false, false},
		{"fail", l96Grade{Verdict: "FAIL"}, true, false, false},
		{"nm_with_console", l96Grade{Verdict: l96NotMeasured, Why: "level_not_read"}, true, false, true},
		{"nm_no_console_only", l96Grade{Verdict: l96NotMeasured, Why: "no_serial_console", OnlyConsoleMissing: true}, false, true, false},
		// The reviewer's probe: the admin path was lost at s-new-stopped on an image with no console.
		{"nm_no_console_but_more", l96Grade{Verdict: l96NotMeasured, Why: "admin_path_lost"}, false, false, true},
	}
	for _, tc := range cases {
		skip, fail := l96RunResult(tc.g, tc.console)
		if skip != tc.skip || fail != tc.ko {
			t.Fatalf("%s: skip %v fail %v, want skip %v fail %v", tc.name, skip, fail, tc.skip, tc.ko)
		}
	}
}

// 2: EOS answers an SSH login under ERROR with its own refusal and no prompt. That is no_session, and only with all
// three: the device's words, no prompt after them, and port49's store_unavailable record. The text is the run note's
// (s-new-error).
func TestL96SSHRefusedByAuthorizationUnderError(t *testing.T) {
	said := "none of [\"leaf1>\" \"leaf1#\"] appeared on the SSH CLI as breakglass within 1m0s; what it said was:\n" +
		"Last login: Fri Dec 18 02:46:55 2026 from 172.100.100.1\r\nAuthorization denied: port49: authorization store unavailable\r\n"
	recs := []string{"error store_unavailable"}
	if !l96NoSessionByError("leaf1", said, recs) {
		t.Fatal("all three hold: no_session")
	}
	if l96NoSessionByError("leaf1", said, nil) {
		t.Fatal("no port49 record: not proved")
	}
	if l96NoSessionByError("leaf1", said, []string{"fail token_not_found"}) {
		t.Fatal("a record that is not store_unavailable does not prove ERROR")
	}
	if l96NoSessionByError("leaf1", strings.ReplaceAll(said, "Authorization denied", "Something else"), recs) {
		t.Fatal("without the device's words it is a timeout")
	}
	// A prompt after the words means a session did open.
	if l96NoSessionByError("leaf1", said+"leaf1>", recs) {
		t.Fatal("a prompt followed: not a refusal")
	}
}

// 3: an accepted secret warns even when the cell's state was not proved.
func TestGradeL96AcceptedSecretWarnsWhenNotProved(t *testing.T) {
	r := l96PassRun("eos")
	l96Replace(&r, l96NotPriv(l96BG("c-new-stopped", "new", "stopped", "console")))
	r.Cells = append(r.Cells, l96BG("x-ES-stopped", "new+ES", "stopped", "console"))
	u := l96User("u-EC-error", "new+EC", "error", "raised")
	u.StateOK = false // not proved
	r.Cells = append(r.Cells, u)
	low := l96BG("x-EC-stopped-low", "new+EC", "stopped", "console")
	low.Who, low.Arrival, low.Level, low.Config, low.Records = "low", "#", 15, "entered", nil
	low.Enable, low.WrongSecret, low.StateOK = "raised", true, false
	r.Cells = append(r.Cells, low)
	g := gradeL96(r)
	for _, want := range []string{
		"WARNING: under EC a port49 user's enable took the local secret over SSH during ERROR",
		"WARNING: under EC the level-1 account reached privileged mode with a wrong enable secret",
	} {
		if !strings.Contains(g.Candidates, want) {
			t.Fatalf("Candidates %q lacks %q", g.Candidates, want)
		}
	}
}

// 4: the default enable list must still be NEW after a candidate is set.
func TestL96DefaultListIsNewAfterACandidate(t *testing.T) {
	ok := "aaa authentication enable default group port49\r\naaa authentication enable console local\r\naaa authorization exec default group port49 local\r\n"
	if !l96DefaultListIsNew("eos", ok) {
		t.Fatal("NEW with a console list is NEW")
	}
	for name, raw := range map[string]string{
		"old":     "aaa authentication enable default group port49 local\r\n",
		"missing": "aaa authorization exec default group port49 local\r\n",
		"twice":   "aaa authentication enable default group port49\r\naaa authentication enable default local\r\n",
	} {
		if l96DefaultListIsNew("eos", raw) {
			t.Fatalf("%s read as NEW", name)
		}
	}
}

// 5: if EOS refuses `no ... local`, the plain `no` forms are tried, and which one worked is recorded.
func TestL96UndoFallsBackToThePlainNoForms(t *testing.T) {
	refuse := func(prefix string) func(...string) error {
		return func(lines ...string) error {
			for _, l := range lines {
				if strings.HasSuffix(l, " local") {
					return errors.New(`"` + l + `" was refused: % Invalid input`)
				}
			}
			return nil
		}
	}
	var pushed [][]string
	push := func(lines ...string) error {
		pushed = append(pushed, lines)
		return refuse("")(lines...)
	}
	form, err := l96UndoWithFallback("EL", push)
	if err != nil {
		t.Fatalf("the plain forms were not tried: %v", err)
	}
	if !strings.Contains(form, "no aaa authentication login console") || !strings.Contains(form, "no aaa authentication enable console") || !strings.Contains(form, "refused") {
		t.Fatalf("form %q should name the plain forms that worked", form)
	}
	if len(pushed) != 2 {
		t.Fatalf("pushed %v, want the `local` forms and then the plain ones", pushed)
	}
	// The standard form works: no fallback.
	pushed = nil
	form, err = l96UndoWithFallback("EC", func(lines ...string) error { pushed = append(pushed, lines); return nil })
	if err != nil || len(pushed) != 1 || !strings.Contains(form, "no aaa authentication enable console local") {
		t.Fatalf("form %q err %v pushed %v", form, err, pushed)
	}
	// A failure that is not a refusal is not retried.
	n := 0
	if _, err := l96UndoWithFallback("EC", func(...string) error { n++; return errors.New("timed out") }); err == nil || n != 1 {
		t.Fatalf("err %v after %d pushes, want the error after one", err, n)
	}
	// Both forms refused: the error comes back.
	if _, err := l96UndoWithFallback("EC", func(...string) error { return errors.New("was refused") }); err == nil {
		t.Fatal("both forms refused: want an error")
	}
	// ES has no second form.
	if _, err := l96UndoWithFallback("ES", func(...string) error { return errors.New("was refused") }); err == nil {
		t.Fatal("ES has one form")
	}
}
