//go:build lab

package lab

import (
	"fmt"
	"strings"
	"testing"
)

// stepsUnknown lists the steps of a cell that came out as anything but a measured result.
func stepsUnknown(o *l98Obs) []string {
	var bad []string
	for _, s := range o.Steps {
		switch s.Result {
		case "in", "refused", "no_prompt":
		default:
			bad = append(bad, s.Result+": "+s.Label)
		}
	}
	return bad
}

// Cell S played start to end on a fake router, for each platform: every check must give a measured result (or say why it
// did not), and the cell must reach its last stop.
func TestL98FakeRouterPlaysCellS(t *testing.T) {
	for _, sel := range []string{"iosxe", "eos"} {
		t.Run(sel, func(t *testing.T) {
			v, _ := fakeStopEnv(t, sel)
			if v.xe {
				v.cellStops()
			} else {
				stops, err := l98EOSStopPoints(v.dLines)
				if err != nil {
					t.Fatal(err)
				}
				v.stopsCell("S", v.dLines, stops, func(int) []string { return []string{"up", "stopped", "error"} })
			}
			o := v.cell("S")
			if o == nil {
				t.Fatalf("no cell S; facts: %v", v.n.facts)
			}
			if o.Missing != "" {
				t.Fatalf("cell S stopped: %s; facts: %s", o.Missing, strings.Join(v.n.facts, "\n"))
			}
			if bad := stepsUnknown(o); len(bad) > 0 {
				t.Errorf("%d checks gave no measured result:\n%s\nthe note's facts:\n%s", len(bad), strings.Join(bad, "\n"), strings.Join(v.n.facts, "\n"))
			}
			for _, s := range o.Steps {
				if s.Must && s.Result != "refused" {
					t.Errorf("a check that must be refused came out %q: %s", s.Result, s.Label)
				}
			}
			// What the fake router does at the stop where the default login list is in, so a wrong reading shows.
			want := map[string]string{
				"after the default login list, port49d up, break-glass over SSH, login":              "refused",
				"after the default login list, port49d up, port49 user over SSH, login":              "in at level 15",
				"after the default login list, port49d stopped, break-glass over SSH, login":         "in at level 15",
				"after the default login list, port49d stopped, level-1 account over SSH, login":     "in at level 1",
				"after the default login list, port49d up, console, wrong password":                  "refused",
				"after the default login list, port49d stopped, console, wrong password":             "refused",
				"after the default login list, port49d answering ERROR, console, wrong password":     "refused",
				"after the default login list, port49d stopped, console, break-glass":                "in at level 15",
				"after the default login list, port49d answering ERROR, break-glass over SSH, login": "in at level 15",
			}
			if !v.xe {
				want = map[string]string{
					"after the default login list, port49d up, break-glass over SSH, login":                       "refused",
					"after the default login list, port49d up, port49 user over SSH, login":                       "in at level 15",
					"after the default login list, port49d stopped, break-glass over SSH, login":                  "in at level 15",
					"after the default login list, port49d up, console (before the SSH checks), wrong password":   "refused",
					"after the default login list, port49d stopped, console (before the SSH checks), break-glass": "in at level 1",
					"after the default login list, port49d answering ERROR, break-glass over SSH, login":          "no prompt (the switch gave none; port49 recorded store_unavailable)",
				}
			}
			for _, s := range o.Steps {
				if w, ok := want[s.Label]; ok {
					got := l98StepWords(s)
					if !strings.HasPrefix(got, w) {
						t.Errorf("%s: %q, want %q", s.Label, got, w)
					}
					delete(want, s.Label)
				}
			}
			for label := range want {
				t.Errorf("no such check in the cell: %s", label)
			}
		})
	}
}

// The whole pass on a fake router, from the first deploy to the note: every cell runs, none ends NOT MEASURED, and the first
// line of the note says what the cells showed.
func TestL98FakeRouterPlaysTheWholeStopPass(t *testing.T) {
	for _, sel := range []string{"iosxe", "eos"} {
		t.Run(sel, func(t *testing.T) {
			v, _ := fakeStopEnvBeforeTheNote(t, sel)
			v.runStopPass()
			if len(v.n.facts) == 0 || !strings.HasPrefix(v.n.facts[0], "In short: ") {
				t.Fatalf("the note has no In short line: %v", v.n.facts)
			}
			short := v.n.facts[0]
			t.Log(short)
			for _, want := range []string{"of those checks were refused", "R1 (", "the whole file went in again as", "After it, with port49d up:"} {
				if !strings.Contains(short, want) {
					t.Errorf("In short lacks %q: %s", want, short)
				}
			}
			if strings.Contains(short, "UNEXPECTED") {
				t.Errorf("a login did what nobody intended: %s", short)
			}
			for _, id := range []string{"S", "O", "R1"} {
				if v.cell(id) == nil {
					t.Errorf("cell %s did not run", id)
				}
			}
		})
	}
}

// A router that lets break-glass in by itself, with no record of port49's, and then asks port49d only for the `enable` secret:
// the login must not be counted as port49d having answered. The `enable` record is in the same group as the login, and used to
// prove it.
func TestL98FakeRouterLettingBreakGlassInByItselfIsNotProvedByTheEnableRecord(t *testing.T) {
	v, r := fakeStopEnv(t, "iosxe")
	r.byItself = true
	stops, err := l98DStopPoints(v.dLines)
	if err != nil {
		t.Fatal(err)
	}
	v.stopsCell("S", v.dLines, stops[:7], l98StatesFor)
	o := v.cell("S")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	found := false
	for _, s := range o.Steps {
		if s.Label == "after the enable line, port49d up, break-glass over SSH, login" {
			found = true
			if s.Result != "not measured" || s.Seen != "in" {
				t.Errorf("the login the router let in by itself came out %q (seen %q), want not measured (seen in)", s.Result, s.Seen)
			}
		}
	}
	if !found {
		t.Error("the check is not in the cell")
	}
}

// A resume cell played start to end on a fake router: the break, the login again, the whole file pasted again, and the logins
// after it. At least one try must finish, and every check after it must give a measured result.
func TestL98FakeRouterPlaysAResume(t *testing.T) {
	for _, tc := range []struct {
		sel string
		n   int
		at  int
	}{{"iosxe", 1, 4}, {"iosxe", 4, 7}, {"eos", 1, 2}} {
		t.Run(fmt.Sprintf("%s_R%d", tc.sel, tc.n), func(t *testing.T) {
			v, _ := fakeStopEnv(t, tc.sel)
			var stops []l98Stop
			var err error
			if v.xe {
				stops, err = l98DStopPoints(v.dLines)
			} else {
				stops, err = l98EOSStopPoints(v.dLines)
			}
			if err != nil {
				t.Fatal(err)
			}
			id := fmt.Sprintf("R%d", tc.n)
			v.cellResume(id, tc.n, stops[tc.at])
			o := v.cell(id)
			if o == nil || o.Missing != "" {
				t.Fatalf("cell %s did not run: %+v; facts: %s", id, o, strings.Join(v.n.facts, "\n"))
			}
			for _, a := range o.Resume {
				t.Logf("%s: in %v arrived %d level %d typed %v lines %d refused %d read back %q why %q", a.Who, a.In, a.Arrived, a.Level, a.Typed, a.Lines, a.Refused, a.ReadBack, a.Why)
			}
			finished := false
			for _, a := range o.Resume {
				finished = finished || a.Finished()
			}
			if !finished {
				t.Errorf("no try finished the paste: %s", strings.Join(v.n.facts, "\n"))
			}
			if bad := stepsUnknown(o); len(bad) > 0 {
				t.Errorf("%d checks after the resume gave no measured result:\n%s\nfacts:\n%s", len(bad), strings.Join(bad, "\n"), strings.Join(v.n.facts, "\n"))
			}
		})
	}
}
