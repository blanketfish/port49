package ci

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	navPage   = regexp.MustCompile(`(?m)^\s*- (?:"([^"]+)"|([^:"\n]+)): (\S+\.md)\s*$`)
	pageTitle = regexp.MustCompile(`(?m)^# (.+?)(?:\s*\{#[^}]*\})?$`)
	navStep   = regexp.MustCompile(`^\d+\. `)
)

// titleFitsMenu reports whether a page's title says what its menu entry says:
// the same words, or the menu's words inside a longer title ("Helm" for
// "Install with Helm"). A step number belongs to the menu alone.
func titleFitsMenu(menu, title string) bool {
	clean := func(s string) string {
		return strings.ToLower(strings.ReplaceAll(navStep.ReplaceAllString(s, ""), "`", ""))
	}
	return strings.Contains(clean(title), clean(menu))
}

// A reader who clicks "Remove many devices" must land on a page called that, not "Large removals".
func TestAPagesTitleSaysWhatItsMenuEntrySays(t *testing.T) {
	root := filepath.Join("..", "..")
	nav, err := os.ReadFile(filepath.Join(root, "mkdocs.yml"))
	if err != nil {
		t.Fatal(err)
	}
	pages := navPage.FindAllStringSubmatch(string(nav), -1)
	if len(pages) < 100 {
		t.Fatalf("mkdocs.yml: found %d pages in the menu, want over 100", len(pages))
	}
	for _, p := range pages {
		menu, page := p[1]+p[2], p[3]
		if page == "index.md" {
			continue // the home page is called port49
		}
		b, err := os.ReadFile(filepath.Join(root, "docs", "site", page))
		if err != nil {
			t.Error(err)
			continue
		}
		m := pageTitle.FindStringSubmatch(string(b))
		if m == nil {
			t.Errorf("%s has no title line (# ...)", page)
			continue
		}
		if !titleFitsMenu(menu, m[1]) {
			t.Errorf("%s: the menu says %q, the page is called %q: use the menu's words in the title", page, menu, m[1])
		}
	}
}
