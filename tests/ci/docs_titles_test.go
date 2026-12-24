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
	navNumber = regexp.MustCompile(`(?m)^\s*- "?\d+[.)] .*$`)
)

// titleFitsMenu reports whether a page's title says what its menu entry says:
// the same words, or the menu's words inside a longer title ("Helm" for
// "Install with Helm").
func titleFitsMenu(menu, title string) bool {
	clean := func(s string) string {
		return strings.ToLower(strings.ReplaceAll(s, "`", ""))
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

// The menu's order shows the sequence; numbered lists are for steps inside a page.
func TestTheMenuHasNoNumbers(t *testing.T) {
	nav, err := os.ReadFile(filepath.Join("..", "..", "mkdocs.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range navNumber.FindAllString(string(nav), -1) {
		t.Errorf("mkdocs.yml: take the number out of the menu entry %q", strings.TrimSpace(l))
	}
	for _, l := range []string{"      - 2. Install the servers:", `      - "3. Sign in": a.md`} {
		if !navNumber.MatchString(l) {
			t.Errorf("the check does not see the number in %q", l)
		}
	}
}
