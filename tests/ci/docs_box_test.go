package ci

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var boxOrTab = regexp.MustCompile(`^\s*(!!!|\?\?\?\+?|===\+?) `)

// boxesWithoutBlank are the numbers of the lines that start a box or a tab right under other text. Markdown joins such
// a line to the text above it, so the reader sees "!!! warning" in a paragraph.
func boxesWithoutBlank(text string) []int {
	var at []int
	code, above := false, ""
	for i, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			code = !code
		}
		if !code && i > 0 && boxOrTab.MatchString(l) && strings.TrimSpace(above) != "" {
			at = append(at, i+1)
		}
		above = l
	}
	return at
}

func TestABoxHasABlankLineAboveIt(t *testing.T) {
	if got := boxesWithoutBlank("- item\n!!! warning \"W\"\n\n=== \"A\"\n\n```\nx\n!!! y\n```\n"); len(got) != 1 || got[0] != 2 {
		t.Fatalf("the check itself found lines %v, want [2]", got)
	}
	for _, page := range sitePages(t) {
		for _, n := range boxesWithoutBlank(readFile(t, filepath.Join(docsRoot, filepath.FromSlash(page)))) {
			t.Errorf("%s:%d starts a box or a tab with no blank line above it, so it doesn't show as one", page, n)
		}
	}
}
