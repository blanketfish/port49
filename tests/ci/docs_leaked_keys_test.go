package ci

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A new key or certificate doesn't always shut the old one out, so every page about one says what to do if it leaked. The section is
// the first one, and starts with the access that leaked it. It is short, because most readers come for the steps below it: details are in a
// section at the end of the page. The index links to it.

const (
	leakedHeading = "## If it leaked {#leaked}"
	leakedWords   = 85 // about five lines on the site
)

var leakedSteps = []string{
	"\n1. **Close the access that leaked it,**",
	"\n2. **Shut the ",
	"\n3. **Look at ",
}

// leakFindings is what a key page lacks.
func leakFindings(text string) []string {
	i := strings.Index(text, "\n## ")
	if i < 0 || !strings.HasPrefix(text[i+1:], leakedHeading+"\n") {
		return []string{"its first section isn't " + leakedHeading}
	}
	section, _, _ := strings.Cut(text[i+1+len(leakedHeading):], "\n## ")
	var out []string
	if n := len(strings.Fields(headingID.ReplaceAllString(mdAddress.ReplaceAllString(section, "]"), ""))); n > leakedWords {
		out = append(out, fmt.Sprintf("the section on a leak has %d words, and its limit is %d. Move details to a section at the end of the page, and link it", n, leakedWords))
	}
	for _, step := range leakedSteps {
		at := strings.Index(section, step)
		if at < 0 {
			out = append(out, "the section on a leak has no step that starts with "+strings.TrimSpace(step)+", or not in this order")
			continue
		}
		section = section[at+len(step):]
	}
	return out
}

var keyPageLink = regexp.MustCompile(`\]\(([a-z-]+\.md)[)#]`)

// indexLeakFindings is each table row that sends the reader to a key page and doesn't say what to do if the key leaked.
func indexLeakFindings(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if m := keyPageLink.FindStringSubmatch(line); strings.HasPrefix(line, "| ") && m != nil && !strings.Contains(line, "[If it leaked](") {
			out = append(out, line)
		}
	}
	return out
}

func TestEveryKeyPageSaysWhatToDoIfItLeaked(t *testing.T) {
	pages, err := filepath.Glob(filepath.Join(docsRoot, "operate", "keys", "*.md"))
	if err != nil || len(pages) < 8 {
		t.Fatalf("%d key pages, %v: want 8 or more", len(pages), err)
	}
	for _, p := range pages {
		text := readFile(t, p)
		if filepath.Base(p) == "index.md" {
			for _, row := range indexLeakFindings(text) {
				t.Errorf(`%s: this row has no link "If it leaked": %s`, p, row)
			}
			continue
		}
		for _, f := range leakFindings(text) {
			t.Errorf("%s: %s", p, f)
		}
	}
}

func TestTheLeakCheckFindsAPageWithoutIt(t *testing.T) {
	good := "# Key\n\nReplace it.\n\n" + leakedHeading + "\n\n1. **Close the access that leaked it,** or so.\n2. **Shut the old key out.** Do it.\n3. **Look at what was done.** Look.\n\n## Steps\n"
	if got := leakFindings(good); len(got) != 0 {
		t.Errorf("a good page: %q", got)
	}
	for name, bad := range map[string]string{
		"no section":       strings.Replace(good, leakedHeading, "## Other", 1),
		"not the first":    strings.Replace(good, leakedHeading, "## Other\n\n"+leakedHeading, 1),
		"no first step":    strings.Replace(good, "Close the access", "Renew", 1),
		"steps turned":     strings.NewReplacer("1. **Close the access that leaked it,**", "2. **Shut the", "2. **Shut the", "1. **Close the access that leaked it,**").Replace(good),
		"too long":         strings.Replace(good, "Do it.", strings.Repeat("Do it. ", 60), 1),
		"a step elsewhere": strings.Replace(good, "3. **Look at", "\n## Steps\n\n3. **Look at", 1),
	} {
		if len(leakFindings(bad)) == 0 {
			t.Errorf("%s: not found", name)
		}
	}
	if got := indexLeakFindings("| a | [Renew](x-y.md#renew) |\n| b | [Renew](z.md). [If it leaked](z.md#leaked) |\ntext [x](x-y.md)\n"); len(got) != 1 {
		t.Errorf("index rows: %q, want the first", got)
	}
}
