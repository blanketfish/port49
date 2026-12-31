package ci

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The release job publishes packaging/release-notes/v<version>.md as the release's text (Makefile, release-packages). A version with no file
// would stop the release after the tag, so the tree must have it before. GitHub takes 125,000 characters; a text for people is far shorter.
func TestTheVersionInTheTreeHasItsReleaseNotes(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, "clients", "python", "pyproject.toml"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^version = "([^"]+)"$`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("clients/python/pyproject.toml has no version")
	}
	notes, err := os.ReadFile(filepath.Join(repoRoot, "packaging", "release-notes", "v"+string(m[1])+".md"))
	if err != nil {
		t.Fatalf("write the release's text: %v", err)
	}
	if n := len(notes); n < 200 || n > 20000 {
		t.Errorf("the release's text has %d characters, want 200 to 20,000", n)
	}
	// Each link to our site opens a page that the tree has.
	links := regexp.MustCompile(`https://blanketfish\.github\.io/port49/latest/([a-z0-9/-]*)`).FindAllStringSubmatch(string(notes), -1)
	if len(links) == 0 {
		t.Error("the release's text links to no page of the site")
	}
	for _, l := range links {
		p := strings.Trim(l[1], "/")
		site := filepath.Join(repoRoot, "docs", "site", filepath.FromSlash(p))
		if _, err := os.Stat(site + ".md"); err == nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(site, "index.md")); err != nil {
			t.Errorf("the release's text links to %s, and the site has no such page", l[0])
		}
	}
}
