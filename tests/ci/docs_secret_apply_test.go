package ci

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docblocks"
)

var (
	createSecret = regexp.MustCompile(`create secret (?:generic|tls) (\S+)`)
	secretEntry  = regexp.MustCompile(`--(?:from-file|from-literal|cert|key)=`)
)

// secretCommand is one `kubectl create secret` of a block: the Secret it names, how many entries it puts in it, and whether its output is applied.
type secretCommand struct {
	name    string
	entries int
	applied bool
	dryRun  bool
	where   string
}

// secretCommands reads the commands of the sh blocks of a text. A line that ends in a backslash or a pipe goes on in the next one.
func secretCommands(where, text string) []secretCommand {
	var out []secretCommand
	for _, b := range docblocks.Lang(text, "sh") {
		var joined []string
		var cur []string
		for _, l := range strings.Split(b.Body, "\n") {
			l = strings.TrimSpace(l)
			cur = append(cur, strings.TrimSuffix(l, "\\"))
			if !strings.HasSuffix(l, "\\") && !strings.HasSuffix(l, "|") {
				joined = append(joined, strings.Join(cur, " "))
				cur = nil
			}
		}
		joined = append(joined, strings.Join(cur, " "))
		for _, c := range joined {
			m := createSecret.FindStringSubmatch(c)
			if m == nil {
				continue
			}
			before, after, piped := strings.Cut(c, "|")
			out = append(out, secretCommand{name: m[1], entries: len(secretEntry.FindAllString(before, -1)),
				applied: piped && regexp.MustCompile(`kubectl\b.*\bapply\b`).MatchString(after), dryRun: strings.Contains(before, "--dry-run"), where: where})
		}
	}
	return out
}

// A Secret that a page makes again with apply holds only the entries of that command afterwards, and the last-applied annotation of an earlier apply takes the others
// out. So no block on any page may apply a Secret made with fewer entries than the install's command for the same Secret. To change one entry, a page patches.
func TestNoPageAppliesASecretWithFewerEntriesThanTheInstall(t *testing.T) {
	files := map[string]string{}
	readme, err := os.ReadFile("../../deploy/helm/port49/README.md")
	if err != nil {
		t.Fatal(err)
	}
	files["deploy/helm/port49/README.md"] = string(readme)
	for _, page := range sitePages(t) {
		raw, err := os.ReadFile(filepath.Join(docsRoot, page))
		if err != nil {
			t.Fatal(err)
		}
		files["docs/site/"+page] = string(raw)
	}
	install := map[string]int{}
	var all []secretCommand
	for where, text := range files {
		for _, c := range secretCommands(where, text) {
			all = append(all, c)
			if !c.applied && !c.dryRun && c.entries > install[c.name] {
				install[c.name] = c.entries
			}
		}
	}
	if len(install) < 5 {
		t.Fatalf("the install's commands for only %d Secrets were found: the test no longer reads them", len(install))
	}
	for _, c := range all {
		if c.applied && strings.HasPrefix(c.name, "$") {
			t.Errorf("%s applies a Secret whose name is a variable (%s): the test can't tell whether it has every entry. Name the Secret", c.where, c.name)
		}
		if c.applied && install[c.name] > c.entries {
			t.Errorf("%s applies the Secret %s with %d entries, and the install makes it with %d: an apply leaves out the others. Patch the entry that changes, or give every entry",
				c.where, c.name, c.entries, install[c.name])
		}
	}
}
