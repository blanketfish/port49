//go:build lab

package lab

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// l96ParseNote reads a committed L96 note back into a note: its facts, its captures and its cells. It is the proof
// tool for the writer: the cells of a real run, rendered again, show whether a fresh note passes the checks that
// read notes. A pipe inside an observation is kept whole (the committed d rows hold an unescaped one).
func l96ParseNote(t *testing.T, raw string) *l88Note {
	t.Helper()
	m := regexp.MustCompile(`(?m)^Platform: (\S+)\. Image: (.+?)\. Transport: (\S+)\. Measured `).FindStringSubmatch(raw)
	if m == nil {
		t.Fatal("no platform line")
	}
	n := newL88Note(platform{name: m[1], version: m[2]}, m[3])
	n.id = "L96"
	inTable := false
	for _, ln := range strings.Split(raw, "\n") {
		switch {
		case strings.HasPrefix(ln, "- "):
			n.facts = append(n.facts, strings.TrimPrefix(ln, "- "))
		case strings.HasPrefix(ln, "Capture: `"):
			rest := strings.TrimPrefix(ln, "Capture: `")
			n.captures = append(n.captures, rest[:strings.Index(rest, "`")])
		case strings.HasPrefix(ln, "Capture: none kept: "):
			n.noCapture = strings.TrimPrefix(ln, "Capture: none kept: ")
		case strings.HasPrefix(ln, "| Cell | Verdict | Observation |"):
			inTable = true
		case inTable && strings.HasPrefix(ln, "|---"):
		case inTable && strings.HasPrefix(ln, "| "):
			parts := strings.SplitN(strings.TrimSuffix(strings.TrimPrefix(ln, "| "), " |"), " | ", 3)
			if len(parts) != 3 {
				t.Fatalf("a row with %d parts: %q", len(parts), ln)
			}
			n.cell(parts[0], parts[1], parts[2], "")
		case inTable && ln == "":
			inTable = false
		}
	}
	return n
}

// With PORT49_L96_RENDER_DIR set, each committed L96 note is rendered again by the writer into that directory.
// Without it the test only checks the rendering of one note.
func TestL96RenderCommittedNotes(t *testing.T) {
	names, err := filepath.Glob("results/L96-*.md")
	if err != nil || len(names) == 0 {
		t.Fatalf("no committed L96 notes: %v", err)
	}
	dir := os.Getenv("PORT49_L96_RENDER_DIR")
	for _, p := range names {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out, err := l96ParseNote(t, string(raw)).render()
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if l88HasControl(out) {
			t.Fatalf("%s: a control character", p)
		}
		for _, ln := range strings.Split(out, "\n") {
			if strings.HasPrefix(ln, "| ") && strings.Contains(ln, "show running-config | ") {
				t.Fatalf("%s: an unescaped pipe in %q", p, ln)
			}
		}
		if dir != "" {
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(p)), []byte(out), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}
