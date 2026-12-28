package docgen

import (
	"fmt"
	"strings"

	"github.com/blanketfish/port49/internal/platform"
)

// platformSetsSnippet is the table of platform sets, which the page about them includes.
const platformSetsSnippet = "docs/site/_snippets/platform-sets.md"

// PlatformSetsSnippet is that table, newest first. Its lines are platform.SetChange, the ones `port49 platform list`
// prints. This package does not install the test set, so the table never holds one.
func PlatformSetsSnippet() string {
	var b strings.Builder
	b.WriteString("| Platform set | What it changed |\n|---|---|\n")
	all := platform.Sets()
	for i := len(all) - 1; i >= 0; i-- {
		name := "`" + all[i] + "`"
		if i == len(all)-1 {
			name += " (newest)"
		}
		fmt.Fprintf(&b, "| %s | %s |\n", name, platform.SetChange(all[i]))
	}
	return b.String()
}
