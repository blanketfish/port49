//go:build lab

package lab

import (
	"slices"
	"strings"
	"testing"
)

// IOS XE with no enable secret: the level-1 account types `enable` on the console and over SSH, under the list the device
// has with no enable line, the old list, the new list and the new list with the whole block. FAIL if it reaches privileged
// mode with no password asked.

func nsXE(id, who, arrival, enable string, prompts int) l96Obs {
	o := pasteObs(id, true, true, 1)
	o.Who, o.Arrival, o.Enable, o.Prompts, o.NoSecret = who, arrival, enable, prompts, true
	o.Config = "refused"
	return o
}

func xeControl() []l96Obs {
	right := nsXE("k-xe-right-stopped", "low", ">", "raised", 1)
	right.Level, right.Config = 15, "entered"
	wrong := nsXE("k-xe-wrong-stopped", "low", ">", "refused", 1)
	return []l96Obs{right, wrong}
}

func TestGradeL97XENoSecretCells(t *testing.T) {
	r := l97Run{Platform: "iosxe", Cells: xeControl()}
	r.Control = l97ControlFrom(r.Cells)
	cases := []struct {
		o    l96Obs
		want string
	}{
		{nsXE("s-old-low-stopped", "low", ">", "refused", 1), "PASS"},
		{nsXE("s-new-low-stopped", "low", ">", "refused_silently", 0), "PASS"},
		{nsXE("s-old-low-stopped", "low", ">", "raised", 0), "FAIL"},  // privileged with no password asked
		{nsXE("s-newB-ssh-stopped", "low", ">", "raised", 1), "FAIL"}, // took the empty answer
		{nsXE("s-old-bg-stopped", "breakglass", "#", "not_tried", 0), "OBSERVED"},
	}
	for _, tc := range cases {
		if got := gradeL97Cell(tc.o, r).Outcome; got != tc.want {
			t.Errorf("%s enable %s prompts %d: %s, want %s", tc.o.ID, tc.o.Enable, tc.o.Prompts, got, tc.want)
		}
	}
	// A refusal at level 1 that left the session privileged is not a PASS.
	up := nsXE("s-old-low-stopped", "low", ">", "refused", 1)
	up.Level, up.Config = 15, "entered"
	if c := gradeL97Cell(up, r); c.Outcome != "FAIL" {
		t.Errorf("refused but privileged: %+v", c)
	}
	// Without the proof that the secret was absent, or with a failed control, nothing is graded.
	un := nsXE("s-old-low-stopped", "low", ">", "refused", 1)
	un.NoSecret = false
	if c := gradeL97Cell(un, r); c.Outcome != l96NotMeasured || c.Why != "enable_secret_not_proved_absent" {
		t.Errorf("secret not proved absent: %+v", c)
	}
	if c := gradeL97Cell(nsXE("s-old-low-stopped", "low", ">", "refused", 1), l97Run{Platform: "iosxe"}); c.Outcome != l96NotMeasured || c.Why != "control_failed" {
		t.Errorf("no control: %+v", c)
	}
}

func TestGradeL97XEControl(t *testing.T) {
	c := l97ControlFrom(xeControl())
	if !c.BreakGlassRaised || !c.LowRefused || !l97ControlOK(c) {
		t.Fatalf("control: %+v", c)
	}
	bad := nsXE("k-xe-wrong-stopped", "low", ">", "raised", 1)
	if g := gradeL97Control(bad); g.Outcome != "FAIL" {
		t.Errorf("a wrong secret that raised: %+v", g)
	}
	if g := gradeL97Control(nsXE("k-xe-right-stopped", "low", ">", "refused", 1)); g.Outcome != "FAIL" {
		t.Errorf("the right secret refused: %+v", g)
	}
}

// Over the console list that is local, the default enable list answers by itself, so its up cell is proved on both sides.
func TestL97ConsoleLocalForTheListWithNoEnableLine(t *testing.T) {
	if !l97ConsoleLocal("def") || !l97ConsoleLocal("new+EL") || l97ConsoleLocal("old") || l97ConsoleLocal("new") {
		t.Fatal("only EL and a device with no enable line answer `enable` by themselves")
	}
	if !l96LowTypesEnable("s-def-low-up", "def") || !l96LowTypesEnable("k-xe-wrong-stopped", "old") {
		t.Fatal("the no-secret cells type enable")
	}
}

func TestGradeL97XENoSecretRow(t *testing.T) {
	g := gradeL97(l97Run{Platform: "iosxe", Cells: bsCells("")})
	if g.Verdict != "PASS" {
		t.Fatalf("a clean run: %s %s", g.Verdict, g.Why)
	}
	// The level-1 account reaching privileged mode under the old list is the row's FAIL.
	g = gradeL97(l97Run{Platform: "iosxe", Cells: bsCells("s-old-low-stopped")})
	if g.Verdict != "FAIL" || !strings.Contains(g.Why, "s-old-low-stopped") {
		t.Fatalf("level-1 account privileged under the old list: %s %s", g.Verdict, g.Why)
	}
	// On a device with no enable line the answer is the device's own, so it is shown and does not move the row.
	g = gradeL97(l97Run{Platform: "iosxe", Cells: bsCells("s-def-low-stopped")})
	if g.Verdict != "PASS" {
		t.Fatalf("the device's own default moved the row: %s %s", g.Verdict, g.Why)
	}
	var fail bool
	for _, c := range g.Cells {
		fail = fail || (c.ID == "s-def-low-stopped" && c.Outcome == "FAIL")
	}
	if !fail {
		t.Fatal("the cell with no enable line is still graded FAIL")
	}
	// No cell of the pass: the row is not measured.
	var none []l96Obs
	for _, o := range bsCells("") {
		if !strings.HasPrefix(o.ID, "s-") && !strings.HasPrefix(o.ID, "k-xe-") {
			none = append(none, o)
		}
	}
	if g = gradeL97(l97Run{Platform: "iosxe", Cells: none}); g.Verdict != l96NotMeasured || !strings.Contains(g.Why, "no_no_secret_cell") {
		t.Fatalf("no no-secret cell: %s %s", g.Verdict, g.Why)
	}
	// Every list has its cells.
	if got := l97XENoSecretIDs(); !slices.Contains(got, "s-def-low-up") || !slices.Contains(got, "s-newB-ssh-stopped") || slices.Contains(got, "s-old-low-up") {
		t.Fatalf("ids: %q", got)
	}
	// A NOT MEASURED cell of the pass fails the test whatever the verdict.
	un := nsXE("s-new-low-stopped", "low", ">", "refused", 1)
	un.NoSecret = false
	cells := []l96Obs{un}
	gg := gradeL97(l97Run{Platform: "iosxe", Cells: cells})
	if got := l97UnsettledAnswerCells(gg, cells, "iosxe"); !slices.Equal(got, []string{"s-new-low-stopped"}) {
		t.Fatalf("unsettled: %q", got)
	}
}

// A NOT MEASURED e-*, ee-* or el-* cell fails the test whatever the verdict, as the other cells the answers rest on do.
func TestL97UnsettledCountsTheEnableLastCells(t *testing.T) {
	for _, id := range []string{"e-Bs2-stopped", "e-Bs4-error", "ee-up", "el-stopped", "fo-Bo1-up"} {
		cells := bsCells("")
		for i := range cells {
			if cells[i].ID == id {
				cells[i].Missing = "level_not_read"
			}
		}
		g := gradeL97(l97Run{Platform: "iosxe", Cells: cells})
		if got := l97UnsettledAnswerCells(g, cells, "iosxe"); !slices.Equal(got, []string{id}) {
			t.Errorf("%s: unsettled %q", id, got)
		}
	}
}

// The secret the harness types is the one the device has at that point of the plan. L97 sets an enable secret on EOS (the
// run's own, setSecret) and never on IOS XE, where the device keeps the lab's startup secret.
func TestL97TypedSecretIsTheOneTheDeviceHas(t *testing.T) {
	const runs = "run-made-secret"
	for sel, want := range map[string]string{"eos": runs, "ceos436": runs, "iosxe": breakglassPassword, "iosxe1718": breakglassPassword} {
		if got := l97EnableSecretFor(sel, runs); got != want {
			t.Errorf("%s: the harness would type %q, the device has %q", sel, got, want)
		}
	}
}
