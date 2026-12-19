package docgen

import (
	"fmt"
	"strings"

	"github.com/blanketfish/port49/internal/decision"
)

// refusalsSnippet is the table of what `port49 token` and `port49 ssh` say when port49 refuses a device, included by the
// Connect page. Its sentences are decision.PersonSays: one source for the terminal and the page.
const refusalsSnippet = "docs/site/_snippets/refusals.md"

// RefusalsSnippet is that table, one row per code, in the table's order.
func RefusalsSnippet() string {
	var b strings.Builder
	b.WriteString("| What port49 says | Code at the end of the line |\n|---|---|\n")
	for _, e := range decision.PersonSaysTable() {
		fmt.Fprintf(&b, "| %s | `%s` |\n", e.Says, e.Reason)
	}
	b.WriteString("\nEach code has two texts. This one is what you are told. The other is what it means to whoever runs " +
		"port49, and is in the [reason codes](../reference/reason-codes.md).\n")
	return b.String()
}
