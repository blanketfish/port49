package lab

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every cell name the grading or the answer looks up is one the harness plans, and every planned cell has a case in the
// harness that makes it, under that name. The names are read from the sources, so a rename in one place fails here.
func TestL98EveryCellNameIsOneTheHarnessMakes(t *testing.T) {
	var planned []string
	for _, sel := range []string{"iosxe", "iosxe1718", "eos"} {
		for _, id := range l98Cells(sel) {
			if !slices.Contains(planned, id) {
				planned = append(planned, id)
			}
		}
	}
	src, err := os.ReadFile("l98_cells.go")
	if err != nil {
		t.Fatal(err)
	}
	looked := map[string]bool{}
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`byID\["([A-Za-z0-9]+)"\]`),
		regexp.MustCompile(`\b(?:pass|is)\("([A-Za-z0-9]+)"`),
		regexp.MustCompile(`\.ID (?:==|!=) "([A-Za-z0-9]+)"`),
		regexp.MustCompile(`ID: "([A-Za-z0-9]+)"`),
		regexp.MustCompile(`\bcell\("([A-Za-z0-9]+)"\)`),
	} {
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			looked[m[1]] = true
		}
	}
	if len(looked) < 8 {
		t.Fatalf("read only %d names from l98_cells.go: %v", len(looked), looked)
	}
	for id := range looked {
		if !slices.Contains(planned, id) && id != "L98" {
			t.Errorf("the grading looks up cell %q, which no plan makes (plans: %v)", id, planned)
		}
	}
	harness, err := os.ReadFile("l98_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range planned {
		if !strings.Contains(string(harness), `case "`+id+`":`) {
			t.Errorf("the plan has cell %q and the harness's run() has no case for it", id)
		}
	}
	// The names the harness gives its cells.
	for _, m := range regexp.MustCompile(`v\.(?:base|skip|cell)\("([A-Za-z0-9]+)"`).FindAllStringSubmatch(string(harness), -1) {
		if !slices.Contains(planned, m[1]) {
			t.Errorf("the harness makes cell %q, which no plan lists", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`id: +"([A-Za-z0-9]+)"`).FindAllStringSubmatch(string(harness), -1) {
		if !slices.Contains(planned, m[1]) {
			t.Errorf("the harness pastes cell %q, which no plan lists", m[1])
		}
	}
}

// The order of teardown: the lab is destroyed from its staged topology, and only then is the staged file removed.
func TestL98TearDownDestroysBeforeItRemoves(t *testing.T) {
	var order []string
	l98TearDown(func() { order = append(order, "down") }, func() { order = append(order, "remove") })
	if !slices.Equal(order, []string{"down", "remove"}) {
		t.Errorf("%v", order)
	}
}

func TestL98MaskHashesHidesACryptHashInALauncherLine(t *testing.T) {
	// A hash made now, with a salt of its own: no hash is committed, not even a made-up one.
	hash := "$" + "6" + "$" + l98Fresh(t) + l98Fresh(t)[:4] + "$" + l98Fresh(t) + l98Fresh(t)
	line := "2026-12-18 launch: typing: enable password sha512 " + hash + " done"
	got := l98MaskHashes(line)
	if strings.Contains(got, hash) || !strings.Contains(got, "enable password sha512 <hash> done") {
		t.Errorf("%q", got)
	}
	if l98MaskHashes("hostname leaf1") != "hostname leaf1" {
		t.Error("a line with no hash changed")
	}
}

func TestL98CommentFactSaysOnlyWhatTheCountsShow(t *testing.T) {
	if l98CommentFact(0, 5, 0) != "" {
		t.Error("IOS XE's file ends on its last command: no sentence")
	}
	if f := l98CommentFact(47, 1, 0); !strings.Contains(f, "did NOT ask") || strings.Contains(f, "ASKED") {
		t.Errorf("one record may be the line that turns authorization on: %s", f)
	}
	if f := l98CommentFact(47, 0, 0); !strings.Contains(f, "did NOT ask") {
		t.Errorf("%s", f)
	}
	if f := l98CommentFact(47, 48, 3); !strings.Contains(f, "ASKED") || !strings.Contains(f, "47 comment lines") || !strings.Contains(f, "3 of them not permitted") {
		t.Errorf("%s", f)
	}
}
