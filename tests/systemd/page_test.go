//go:build systemd

package systemd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
)

// The cells that rotate a key or a certificate run the commands of the page that says how, as the page writes them: the cell reads the
// page, so a page that changes a command is the command the next run uses, and a page that loses one fails
// TestTheRotationPagesHaveTheCellsBlocks before any container starts.

// docPage is the text of a page of the docs site, by its path under docs/site.
func docPage(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "docs", "site", filepath.FromSlash(path)))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// section is the part of a page from the heading line that holds heading, up to the next heading of the same level or a higher one.
func section(t *testing.T, page, heading string) string {
	t.Helper()
	lines := strings.Split(page, "\n")
	start, level := -1, 0
	for i, l := range lines {
		if strings.HasPrefix(l, "#") && strings.Contains(l, heading) {
			start, level = i, len(l)-len(strings.TrimLeft(l, "#"))
			break
		}
	}
	if start < 0 {
		t.Fatalf("the page has no heading with %q", heading)
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		l := lines[i]
		if n := len(l) - len(strings.TrimLeft(l, "#")); n > 0 && n <= level && strings.HasPrefix(l, "#") && strings.HasPrefix(strings.TrimLeft(l, "#"), " ") {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n")
}

// tab is the text of the first tab of a section named name: the lines after `=== "name"` that are blank or indented deeper than it.
func tab(t *testing.T, text, name string) string {
	t.Helper()
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if strings.TrimSpace(l) != `=== "`+name+`"` {
			continue
		}
		indent := len(l) - len(strings.TrimLeft(l, " "))
		var body []string
		for _, m := range lines[i+1:] {
			if strings.TrimSpace(m) != "" && len(m)-len(strings.TrimLeft(m, " ")) <= indent {
				break
			}
			body = append(body, m)
		}
		return strings.Join(body, "\n")
	}
	t.Fatalf("the text has no %q tab", name)
	return ""
}

// shBlocks are the shell blocks of text, as written.
func shBlocks(text string) []string {
	var out []string
	for _, b := range docblocks.Lang(text, "sh") {
		out = append(out, b.Body)
	}
	return out
}

// systemdBlocks are the shell blocks of the systemd tab of the section of a page with heading, and the tab's text for the steps said in words.
func systemdBlocks(t *testing.T, page, heading string) (blocks []string, text string) {
	t.Helper()
	text = tab(t, section(t, page, heading), "systemd")
	return shBlocks(text), text
}

// inlineCommand is the command that a step names in a code span, such as `sudo systemctl restart port49-broker`, found by its start.
func inlineCommand(t *testing.T, text, start string) string {
	t.Helper()
	m := regexp.MustCompile("`(" + regexp.QuoteMeta(start) + "[^`]*)`").FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("the page names no command that starts %q", start)
	}
	return m[1]
}

const (
	issuingCAPage = "operate/keys/issuing-ca.md"
	rotateHeading = "{#rotate-issuing-ca}"
)

// The issuing CA's systemd steps are what the cell runs: block 1 stages and copies, block 2 switches and copies, block 3 removes the old
// CA, and the restarts are named in the steps' words.
func TestTheRotationPagesHaveTheCellsBlocks(t *testing.T) {
	blocks, text := systemdBlocks(t, docPage(t, issuingCAPage), rotateHeading)
	want := []string{"port49-broker rotate-issuing-ca", "port49-broker rotate-issuing-ca", "rm /var/lib/port49-broker/issuing-ca-previous.pem"}
	if len(blocks) != len(want) {
		t.Fatalf("the systemd tab of %s has %d blocks of commands, want %d:\n%s", issuingCAPage, len(blocks), len(want), strings.Join(blocks, "\n--\n"))
	}
	for i, w := range want {
		if !strings.Contains(blocks[i], w) {
			t.Errorf("block %d lacks %q:\n%s", i+1, w, blocks[i])
		}
	}
	if got := inlineCommand(t, text, "sudo systemctl restart port49-broker"); got != "sudo systemctl restart port49-broker" {
		t.Errorf("the restart is %q", got)
	}
}
