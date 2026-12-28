package ci

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A page for people opens with what to do. It doesn't talk about itself or about where the reader will be at the end.

var openingAboutThePage = regexp.MustCompile(`(?i)\b(at the end|this page|with this page|after this page|use this page)\b`)

// openingOf is the first paragraph under the page's title, or "" if it is an included file.
func openingOf(text string) string {
	m := pageTitle.FindStringIndex(text)
	if m == nil {
		return ""
	}
	return strings.SplitN(strings.TrimLeft(text[m[1]:], "\n"), "\n\n", 2)[0]
}

func TestAPageOpensWithWhatToDo(t *testing.T) {
	checked := 0
	for _, page := range sitePages(t) {
		if _, forPeople := wordLimit(page); !forPeople {
			continue
		}
		checked++
		text := readFile(t, filepath.Join(docsRoot, filepath.FromSlash(page)))
		if m := openingAboutThePage.FindString(openingOf(text)); m != "" {
			t.Errorf("%s opens with %q. Say what the reader does, for example \"Load a new policy on every port49d and broker.\"", page, m)
		}
	}
	for _, file := range installPages {
		for _, section := range []string{"install", "upgrade", "troubleshoot"} {
			checked++
			if m := openingAboutThePage.FindString(openingOf("# x\n\n" + strings.TrimSpace(snippetOf(t, file, section)))); m != "" {
				t.Errorf("%s, section %s opens with %q. Say what the reader does.", file, section, m)
			}
		}
	}
	if checked < 70 {
		t.Fatalf("checked %d openings, want 70 or more", checked)
	}
}
