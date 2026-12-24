package ci

import (
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/internal/docgen"
)

// A reader copies a command from a page. The block's title says on which machine it runs, and the page links
// the command's reference entry, which says what it does and what each flag is for.

// isCommandBlock says whether a block holds commands.
func isCommandBlock(b docblocks.Block) bool {
	return slices.Contains([]string{"sh", "bash", "shell", "console"}, b.Lang)
}

// placeFindings is what is wrong with the block titles of one page.
func placeFindings(page, text string, places []string) []string {
	var out []string
	for _, b := range docblocks.Blocks(text) {
		at := fmt.Sprintf("%s:%d", page, b.Line)
		switch place, _, _ := strings.Cut(b.Title, ","); {
		case b.Title == "" && isCommandBlock(b):
			out = append(out, at+`: this command block doesn't say where to run it. Add title="..." with one of: `+strings.Join(places, "; "))
		case b.Title == "":
			out = append(out, at+`: this block has no title. Use the file's path for a file, and title="You should see" for output`)
		case isCommandBlock(b) && !slices.Contains(places, place):
			out = append(out, fmt.Sprintf("%s: %q is not a place a reader knows. Use one of: %s", at, b.Title, strings.Join(places, "; ")))
		}
	}
	return out
}

// commandLinkFindings names each port49 command a page's blocks run without a link to its reference entry.
func commandLinkFindings(page, text string, commands []string) []string {
	var out []string
	for _, c := range commands {
		if !strings.Contains(c, " ") {
			continue // a server program started by its unit
		}
		runs := regexp.MustCompile(`(?m)(?:^|[\s"'(/])` + regexp.QuoteMeta(c) + `(?:\s|$)`)
		// The site links a command named in the text by itself (docs/hooks/links.py).
		if strings.Contains(text, "#"+strings.ReplaceAll(c, " ", "-")) || strings.Contains(text, "`"+c+"`") || strings.Contains(text, "`"+c+" ") {
			continue
		}
		for _, b := range docblocks.Blocks(text) {
			body := b.Body
			for _, sub := range commands { // "port49d key" isn't what "port49d key inventory" runs
				if strings.HasPrefix(sub, c+" ") {
					body = strings.ReplaceAll(body, sub, "")
				}
			}
			if isCommandBlock(b) && runs.MatchString(body) {
				out = append(out, fmt.Sprintf("%s:%d: `%s` runs here, and the page doesn't link its entry in the command reference (#%s on its program's page under reference/commands/)",
					page, b.Line, c, strings.ReplaceAll(c, " ", "-")))
				break
			}
		}
	}
	return out
}

// guidePages are the pages people read to install, run and use port49, with the deploy guides the site includes.
func guidePages(t *testing.T) map[string]string {
	t.Helper()
	pages := map[string]string{}
	out, err := exec.Command("git", "-C", repoRoot, "ls-files", "-z", "docs/site", "deploy").Output()
	if err != nil {
		t.Skipf("no git: %v", err)
	}
	for _, f := range strings.Split(string(out), "\x00") {
		guide := strings.HasPrefix(f, "docs/site/") || strings.HasPrefix(f, "deploy/")
		if guide && strings.HasSuffix(f, ".md") {
			pages[f] = readFile(t, repoRoot+"/"+f)
		}
	}
	if len(pages) < 80 {
		t.Fatalf("found only %d pages, so this check looks in the wrong place", len(pages))
	}
	return pages
}

func TestEveryBlockSaysWhereItRunsOrWhatItIs(t *testing.T) {
	blocks := 0
	for page, text := range guidePages(t) {
		blocks += len(docblocks.Blocks(text))
		for _, f := range placeFindings(page, text, docgen.PlaceTitles()) {
			t.Error(f)
		}
	}
	if blocks < 500 {
		t.Fatalf("read only %d blocks", blocks)
	}
}

func TestEveryCommandInABlockLinksItsReferenceEntry(t *testing.T) {
	pages := guidePages(t)
	for page, text := range pages {
		if strings.HasPrefix(page, "docs/site/reference/") {
			continue // the entries themselves, and the pages generated beside them
		}
		if strings.HasPrefix(page, "docs/site/_snippets/") {
			// Nobody reads a snippet by itself: each page that includes it needs the link.
			users := 0
			for user, with := range pages {
				if !strings.Contains(with, `--8<-- "`+page+`"`) {
					continue
				}
				users++
				for _, f := range commandLinkFindings(user, with+"\n"+text, docgen.CommandsWithAPlace()) {
					t.Errorf("%s (through %s)", f, page)
				}
			}
			if users > 0 {
				continue
			}
		}
		for _, f := range commandLinkFindings(page, text, docgen.CommandsWithAPlace()) {
			t.Error(f)
		}
	}
}

func TestThePlaceAndLinkChecksFindEachMistake(t *testing.T) {
	places, commands := []string{"On your workstation"}, []string{"port49 policy test", "port49d"}
	bad := "```sh\nls\n```\n\n    ```text\n    out\n    ```\n\n```sh title=\"Somewhere\"\nsudo port49 policy test --policy p\n```\n"
	if got := placeFindings("p.md", bad, places); len(got) != 3 {
		t.Errorf("placeFindings: %q, want three", got)
	}
	if got := commandLinkFindings("p.md", bad, commands); len(got) != 1 {
		t.Errorf("commandLinkFindings: %q, want one", got)
	}
	good := "[x](reference/commands/port49.md#port49-policy-test)\n```sh title=\"On your workstation, as root\"\nport49 policy test\n```\n"
	if got := append(placeFindings("p.md", good, places), commandLinkFindings("p.md", good, commands)...); len(got) != 0 {
		t.Errorf("a good page: %q", got)
	}
}
