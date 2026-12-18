package ci

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docgen"
)

// The style sheet (docs/site/contributing/docs-style.md, "Shorthand (replace)") lists words the code and the
// design use that a reader of the docs does not know. This check keeps them out of hand-written prose, read
// the same way as the shape and dash checks: fenced blocks, code spans, URLs and link targets are dropped, so
// a metric or alert name that holds one of the words is fine. The generated reference pages are read too. The
// lab register and the device pages' evidence tables carry the spec's words and are left to their source. The
// style sheet itself names the words, so it is skipped. "Runner" is on the style
// sheet but not here: it is also ordinary English (a test runner, a subprocess runner).

// jargonTerm is one shorthand the docs replace, and what the style sheet says to write instead.
type jargonTerm struct {
	re   *regexp.Regexp
	say  string
	name string
}

var jargonTerms = []jargonTerm{
	{regexp.MustCompile(`(?i)\b(a|the|during a|during the|in a|in the|on the) cut\b|\bcut (region|regions|link)\b|\bregion is cut\b`), "the directory is unreachable", "cut"},
	// "self-heal" is Argo CD's own setting name, so a hyphen before the word is allowed.
	{regexp.MustCompile(`(?i)(^|[^-\w])heal(s|ed|ing)?\b`), "when the link comes back", "heal"},
	{regexp.MustCompile(`(?i)\b(go|goes|went|gone|going) dark\b`), "closes its listeners, so devices use their local login", "dark"},
	{regexp.MustCompile(`(?i)\bcircuits?\b`), "port49d stops sending that kind of request to the store for a short while", "circuit"},
	{regexp.MustCompile(`(?i)\bthe fence\b`), "name the check", "fence"},
	{regexp.MustCompile(`(?i)\bwitness record\b`), "port49d's record of the store's last state", "witness record"},
	{regexp.MustCompile(`(?i)\bkeyspaces?\b`), "the store's records for that region", "keyspace"},
	{regexp.MustCompile(`(?i)\bholds? the line\b`), "say what keeps working", "holds the line"},
	{regexp.MustCompile(`(?i)\bfails? (closed|open)\b|\bfail-(closed|open)\b`), "refuses / allows when it can't check", "fails closed"},
}

const docsStylePage = "docs/site/contributing/docs-style.md"

// jargonFindings lists the lines of text whose prose holds a style-sheet shorthand.
func jargonFindings(file, text string) []string {
	var found []string
	for _, l := range proseOf(text) {
		prose := bareURL.ReplaceAllString(linkTarget.ReplaceAllString(l.Text, "]"), "")
		for _, j := range jargonTerms {
			if m := j.re.FindString(prose); m != "" {
				found = append(found, fmt.Sprintf("%s:%d: %q (write: %s)", file, l.N, m, j.say))
			}
		}
	}
	return found
}

func TestNoPageUsesShorthand(t *testing.T) {
	var found []string
	seen := map[string]bool{}
	for _, s := range docsSources(t) {
		if s.File == docsStylePage || s.File == docgen.LabRegisterPage ||
			strings.HasPrefix(s.File, "docs/site/_snippets/evidence/") {
			continue
		}
		for _, f := range jargonFindings(s.File, s.Text) {
			if !seen[f] {
				seen[f] = true
				found = append(found, f)
			}
		}
	}
	sort.Strings(found)
	for _, f := range found {
		t.Errorf("shorthand the style sheet replaces (%s): %s", docsStylePage, f)
	}
}

func TestShorthandCheckFixtures(t *testing.T) {
	for _, c := range []struct {
		text string
		want int
	}{
		{"In a cut region the login fails.", 1},
		{"On the heal the marks catch up.", 1},
		{"port49d goes dark.", 1},
		{"The circuit opens.", 1},
		{"Watch `port49_store_circuit_open`.", 0},
		{"To cut someone off, revoke them.", 0},
		{"See [stores](stores.md#a-cut-region-at-3am).", 0},
		{"```\nthe fence\n```", 0},
		{"Password sign-in fails closed.", 1},
		{"Suspend Argo CD auto-sync or self-heal.", 0},
	} {
		if got := len(jargonFindings("x.md", c.text)); got != c.want {
			t.Errorf("%q: %d findings, want %d", c.text, got, c.want)
		}
	}
}
