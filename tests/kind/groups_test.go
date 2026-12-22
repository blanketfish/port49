package kind

import (
	"os"
	"strings"
	"testing"
)

// These tests need no cluster and no build tag: `go test ./...` runs them, so a cell that is in no
// group, or in two, is found in the pull request that adds it and not by a CI job that quietly ran
// less than it used to.

func smokeSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("smoke_test.go")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEverySmokeCellIsInExactlyOneGroup(t *testing.T) {
	cells := SmokeCellNames(smokeSource(t))
	if len(cells) < 10 {
		t.Fatalf("found %d cells in smoke_test.go, want the whole list: %v", len(cells), cells)
	}
	for _, p := range GroupProblems(cells, SmokeGroups) {
		t.Error(p)
	}
}

func TestTheGroupCheckCatchesEachMistake(t *testing.T) {
	cells := []string{"a", "b", "c", "sealing_key"}
	good := []SmokeGroup{{"one", []string{"a", "c"}}, {"two", []string{"b", "sealing_key"}}}
	if p := GroupProblems(cells, good); len(p) != 0 {
		t.Fatalf("the good fixture: %v", p)
	}
	for _, c := range []struct {
		name   string
		cells  []string
		groups []SmokeGroup
		want   string
	}{
		{"a cell in no group", cells, []SmokeGroup{{"one", []string{"a", "c"}}, {"two", []string{"sealing_key"}}}, "cell b is in no group"},
		{"a cell in two groups", cells, []SmokeGroup{{"one", []string{"a", "b", "c"}}, {"two", []string{"b", "sealing_key"}}}, "cell b is in 2 groups"},
		{"a cell twice in one group", cells, []SmokeGroup{{"one", []string{"a", "a", "c"}}, {"two", []string{"b", "sealing_key"}}}, "cell a is in 2 groups"},
		{"a group names a cell that does not exist", cells, []SmokeGroup{{"one", []string{"a", "c", "gone"}}, {"two", []string{"b", "sealing_key"}}}, "names cell gone"},
		{"an empty group", cells, []SmokeGroup{{"one", []string{"a", "c"}}, {"two", []string{"b", "sealing_key"}}, {"three", nil}}, "group three has no cells"},
		{"two groups of one name", cells, []SmokeGroup{{"one", []string{"a", "c"}}, {"one", []string{"b", "sealing_key"}}}, "group one is listed twice"},
		{"a group in another order", cells, []SmokeGroup{{"one", []string{"c", "a"}}, {"two", []string{"b", "sealing_key"}}}, "runs c before a"},
		{"sealing_key not last", cells, []SmokeGroup{{"one", []string{"a", "sealing_key", "c"}}, {"two", []string{"b"}}}, "sealing_key must be the last cell"},
		{"a cell the file does not list twice", []string{"a", "b", "c", "c", "sealing_key"}, good, "cell c is listed 2 times"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := strings.Join(GroupProblems(c.cells, c.groups), "\n")
			if !strings.Contains(p, c.want) {
				t.Errorf("want a problem containing %q, got %q", c.want, p)
			}
		})
	}
}

func TestSmokeCellNamesReadsTheCallsInOrder(t *testing.T) {
	src := "cell(t, \"x_1\", f)\n\tcell(t, \"y\", func(t *testing.T) { g() })\n// cell(t, \"commented\" is a mention only\nother(t, \"z\")\n"
	got := strings.Join(SmokeCellNames(src), ",")
	if got != "x_1,y" {
		t.Errorf("got %q, want x_1,y", got)
	}
}

func TestSmokeGroupSelection(t *testing.T) {
	if only, err := smokeGroupCells(""); err != nil || only != nil {
		t.Errorf("no group: %v, %v; want every cell (nil) and no error", only, err)
	}
	only, err := smokeGroupCells(SmokeGroups[0].Name)
	if err != nil || len(only) != len(SmokeGroups[0].Cells) {
		t.Errorf("group %s: %v, %v", SmokeGroups[0].Name, only, err)
	}
	if _, err := smokeGroupCells("nope"); err == nil || !strings.Contains(err.Error(), SmokeGroups[0].Name) {
		t.Errorf("an unknown group must fail and list the known ones: %v", err)
	}
}

func TestACellInNoGroupIsRefusedWhateverTheGroup(t *testing.T) {
	if err := cellGrouped("login", SmokeGroups); err != nil {
		t.Errorf("a cell of a group: %v", err)
	}
	err := cellGrouped("not_in_a_group", SmokeGroups)
	if err == nil || !strings.Contains(err.Error(), "not_in_a_group") {
		t.Errorf("a cell in no group must be refused by name: %v", err)
	}
	if err := cellGrouped("login", nil); err == nil {
		t.Error("with no groups at all, every cell is in none")
	}
}
