package ci

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A text that tells a reader to put an old issuing CA back, a certificate of it, or a backup of the Secret that holds it, may bring back a CA that
// leaked: the thief has its key. So every such text asks about a leak itself. In a page, that is the paragraph (what lies between blank lines); in a
// Go message, a command's help or an alert rule, it is the 600 characters around the words. Texts that mean the CA without its exact name count too:
// "the right files", "the CA", "a backup".
var putsTheOldCABack = regexp.MustCompile(`(?i)(put (it |them |the secret |the old certificate |the recorded ca's certificate |the files |the right files )?back|` +
	`put the right files|restore (it|them|these|those) from (a |another broker or (a |your )|your )?backup|restore .{0,40}from (a |your )?backup|` +
	`from your secrets manager or a backup|copy .issuing-ca\.pem. and .issuing-ca\.key. from)`)

var theCA = regexp.MustCompile(`\bCA\b|issuing-ca|issuing CA`)

func TestNoTextPutsAnOldIssuingCABackWithoutAskingAboutALeak(t *testing.T) {
	check := func(p, text string, window func(text string, at int) string) {
		for _, m := range putsTheOldCABack.FindAllStringIndex(text, -1) {
			if strings.HasPrefix(text[m[1]:], " into the ") || strings.HasPrefix(text[m[1]:], " into ") {
				continue // a session put back into the store: no CA
			}
			w := window(text, m[0])
			if theCA.MatchString(w) && !strings.Contains(strings.ToLower(w), "leak") {
				around := strings.Join(strings.Fields(text[max(0, m[0]-30):min(len(text), m[1]+30)]), " ")
				t.Errorf("%s: a text tells the reader to put an old issuing CA back and doesn't ask about a leak: %q", p, around)
			}
		}
	}
	paragraph := func(text string, at int) string {
		start := strings.LastIndex(text[:at], "\n\n") + 1
		end := strings.Index(text[at:], "\n\n")
		if end < 0 {
			end = len(text) - at
		}
		return text[start : at+end]
	}
	around := func(text string, at int) string { return text[max(0, at-600):min(len(text), at+600)] }
	for _, c := range []struct {
		dir    string
		exts   []string
		window func(string, int) string
	}{
		{"docs/site", []string{".md"}, paragraph},
		{"deploy", []string{".md"}, paragraph},
		{"internal/port49d", []string{".go"}, around},
		{"internal/issuer", []string{".go"}, around},
		{"internal/docgen/descriptions", []string{".yaml"}, around},
		{"deploy/alerts", []string{".yaml"}, around},
	} {
		err := filepath.WalkDir(filepath.Join(repoRoot, filepath.FromSlash(c.dir)), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(p, "_test.go") || strings.HasSuffix(p, ".test.yaml") || strings.Contains(p, "/superpowers/") {
				return err
			}
			ok := false
			for _, e := range c.exts {
				ok = ok || filepath.Ext(p) == e
			}
			if !ok {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			check(p, string(b), c.window)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
