package kind

import (
	"regexp"
	"strings"
)

// The release on the page is port49, and t in the smoke.
var sealingKeyRelease = regexp.MustCompile(`(helm upgrade |helm get values )port49 |port49-(port49d|broker)\b`)

// sealingKeyBlocks is the tab's commands, for a page with one Helm tab that rotates the sealing key.
func sealingKeyBlocks(page string) []string {
	_, after, _ := strings.Cut(page, "\n## The `encryption:` key\n")
	_, after, _ = strings.Cut(after, "\n=== \"Helm\"\n")
	var blocks []string
	for _, l := range strings.SplitAfter(after, "\n") {
		if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "    ") {
			after, _, _ = strings.Cut(after, l) // the tab ends where the indent does
			break
		}
	}
	for _, m := range regexp.MustCompile("(?s)\n    ```sh\n(.*?)\n    ```").FindAllStringSubmatch(after, -1) {
		b := strings.ReplaceAll("\n"+m[1], "\n    ", "\n")[1:]
		blocks = append(blocks, sealingKeyRelease.ReplaceAllStringFunc(b, func(name string) string {
			if cmd, ok := strings.CutSuffix(name, "port49 "); ok {
				return cmd + "t "
			}
			return "t-" + strings.TrimPrefix(name, "port49-")
		}))
	}
	return blocks
}
