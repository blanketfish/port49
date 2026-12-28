package ci

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A text that tells a reader to put an old issuing CA back, a certificate of it, or a backup of the Secret that holds it, may bring back a CA
// that leaked: the thief has its key. So every such paragraph asks about a leak itself. The paragraph is what lies between blank lines.
var putsTheOldCABack = regexp.MustCompile(`(?i)(put (it |them |the secret |the old certificate |the recorded ca's certificate |the files )?back|` +
	`restore (it|them) from (a |another broker or (a |your )|your )?backup|from your secrets manager or a backup|copy .issuing-ca\.pem. and .issuing-ca\.key. from)`)

func TestNoTextPutsAnOldIssuingCABackWithoutAskingAboutALeak(t *testing.T) {
	for _, dir := range []string{"docs/site", "deploy"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, filepath.FromSlash(dir)), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(p) != ".md" || strings.Contains(p, "/superpowers/") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			for _, para := range regexp.MustCompile(`\n\s*\n`).Split(string(b), -1) {
				if !strings.Contains(para, "issuing-ca") && !strings.Contains(para, "issuing CA") {
					continue
				}
				if putsTheOldCABack.MatchString(para) && !strings.Contains(strings.ToLower(para), "leak") {
					first := strings.SplitN(strings.TrimSpace(para), "\n", 2)[0]
					if len(first) > 90 {
						first = first[:90]
					}
					t.Errorf("%s: a paragraph tells the reader to put an old issuing CA back and doesn't ask about a leak: %q", p, first)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
