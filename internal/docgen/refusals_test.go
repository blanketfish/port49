package docgen

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/decision"
)

// The page's table of what a refusal says is written from decision.PersonSays, so the terminal and the page cannot differ,
// and it says that each code has two texts.
func TestRefusalsSnippetIsWrittenFromTheTableOfSentences(t *testing.T) {
	got := RefusalsSnippet()
	for _, e := range decision.PersonSaysTable() {
		if !strings.Contains(got, e.Says) || !strings.Contains(got, "`"+string(e.Reason)+"`") {
			t.Errorf("the snippet leaves out %s: %q", e.Reason, e.Says)
		}
	}
	if !strings.Contains(got, "reason-codes.md") || !strings.Contains(got, "what it means to whoever runs port49") {
		t.Errorf("the snippet does not say that each code has a second text for the operator, in the reason codes page")
	}
	if strings.Contains(got, "\n\n\n") || !strings.HasSuffix(got, "\n") {
		t.Errorf("snippet is not tidy: %q", got)
	}
}

func TestPagesWritesTheRefusalsSnippet(t *testing.T) {
	pages, err := Pages("../..")
	if err != nil {
		t.Fatal(err)
	}
	if pages[refusalsSnippet] != RefusalsSnippet() {
		t.Errorf("%s is not written from the table", refusalsSnippet)
	}
}
