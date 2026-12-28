package docgen

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/platforms"
)

// The table of platform sets is written from the sets port49 has and their lines, newest first, and the page includes it.
func TestPlatformSetsSnippetIsWrittenFromTheSets(t *testing.T) {
	got := PlatformSetsSnippet()
	want := "| Platform set | What it changed |\n|---|---|\n| `1.4.0` (newest) | The first set port49 ships. |\n"
	if got != want {
		t.Errorf("the table is\n%s\nwant\n%s", got, want)
	}
	if strings.Contains(got, "0.9.0") || strings.Contains(got, "For tests") {
		t.Error("the table holds the test set")
	}
}

// The table names every set directory under platforms/ and no other: a set that is added or removed there and not in
// the table, or the other way round, fails here.
func TestPlatformSetsSnippetNamesEverySetFile(t *testing.T) {
	entries, err := fs.ReadDir(platforms.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() && regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(e.Name()) {
			dirs = append(dirs, e.Name())
		}
	}
	var inTable []string
	for _, m := range regexp.MustCompile("(?m)^\\| `([0-9.]+)`").FindAllStringSubmatch(PlatformSetsSnippet(), -1) {
		inTable = append(inTable, m[1])
	}
	if strings.Join(dirs, ",") != strings.Join(reverse(inTable), ",") || strings.Join(dirs, ",") != strings.Join(platform.Sets(), ",") {
		t.Errorf("platforms/ has %v, the table %v, Sets() %v", dirs, inTable, platform.Sets())
	}
	if len(dirs) == 0 {
		t.Fatal("no set directory read")
	}
}

func reverse(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[len(s)-1-i] = v
	}
	return out
}

func TestPagesWritesThePlatformSetsSnippet(t *testing.T) {
	pages, err := Pages("../..")
	if err != nil {
		t.Fatal(err)
	}
	if pages[platformSetsSnippet] != PlatformSetsSnippet() {
		t.Errorf("%s is not written from the sets", platformSetsSnippet)
	}
}
