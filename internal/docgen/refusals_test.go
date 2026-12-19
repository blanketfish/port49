package docgen

import (
	"os"
	"path/filepath"
	"strconv"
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

// The Python library says the same sentences as the CLI: its table is written from decision.PersonSays, and the committed
// file is checked against it, so a sentence changed in Go but not regenerated fails here.
func TestThePythonLibrarysSentencesAreWrittenFromTheTable(t *testing.T) {
	got := PythonRefusals()
	for _, e := range decision.PersonSaysTable() {
		if !strings.Contains(got, strconv.Quote(string(e.Reason))+": "+strconv.Quote(e.Says)+",\n") {
			t.Errorf("the Python table leaves out or changes %s", e.Reason)
		}
	}
	if !strings.HasPrefix(got, "# Generated") || !strings.HasSuffix(got, "}\n") {
		t.Errorf("the Python table is not a generated file: %q", got)
	}
}

func TestPagesWritesThePythonRefusals(t *testing.T) {
	pages, err := Pages("../..")
	if err != nil {
		t.Fatal(err)
	}
	if pages[pythonRefusals] != PythonRefusals() {
		t.Errorf("%s is not written from the table", pythonRefusals)
	}
	disk, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(pythonRefusals)))
	if err != nil {
		t.Fatal(err)
	}
	if string(disk) != PythonRefusals() {
		t.Errorf("%s is out of date: run make docs", pythonRefusals)
	}
}
