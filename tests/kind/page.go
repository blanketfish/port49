package kind

import (
	"regexp"
	"strings"
)

// pageRelease turns the pages' release, port49, into the smoke's, t. A Secret's name begins with port49- too and stays.
var pageRelease = []struct {
	from *regexp.Regexp
	to   string
}{
	{regexp.MustCompile(`(helm upgrade |helm get values )port49 `), "${1}t "},
	{regexp.MustCompile(`port49-((?:port49d|broker|inventory)-\d)`), "t-$1"},
	{regexp.MustCompile(`(statefulset/|configmap |https://)port49-`), "${1}t-"},
	{regexp.MustCompile(`(configmap t-\S+ )port49-`), "${1}t-"},
}

var pageBlock = regexp.MustCompile("(?s)( *)```sh[^\n]*\n(.*?)```")

// pageBlocks is the blocks of shell commands in text, for the smoke's release.
func pageBlocks(text string) []string {
	var blocks []string
	for _, m := range pageBlock.FindAllStringSubmatch(text, -1) {
		b := strings.ReplaceAll("\n"+m[2], "\n"+m[1], "\n")[1:]
		for _, r := range pageRelease {
			b = r.from.ReplaceAllString(b, r.to)
		}
		blocks = append(blocks, b)
	}
	return blocks
}

// helmTab is the text of the first Helm tab below a heading of a page.
func helmTab(page, heading string) string {
	_, after, _ := strings.Cut(page, "\n"+heading+"\n")
	_, after, _ = strings.Cut(after, "\n=== \"Helm\"\n")
	var tab strings.Builder
	for _, l := range strings.SplitAfter(after, "\n") {
		if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "    ") {
			break // the tab ends where the indent does
		}
		tab.WriteString(l)
	}
	return tab.String()
}

const sealingKeyHeading = "## The `encryption:` key"
