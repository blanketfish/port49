package platform

import (
	"strings"
	"testing"
)

// Every config check a built-in set ships has a plain finding text, so a new
// set cannot ship a check whose finding prints the set's own wording, and
// each says what to do in words free of the spec's vocabulary.
func TestEveryShippedConfigCheckHasPlainSays(t *testing.T) {
	for _, version := range Sets() {
		set, _ := Set(version)
		for name, d := range set {
			for _, c := range d.ConfigChecks {
				s, ok := plainSays[c.Match]
				if !ok {
					t.Errorf("set %s %s: no plain text for %q", version, name, c.Match)
					continue
				}
				if got := PlainSays(c); got != s {
					t.Errorf("set %s %s: PlainSays %q, want %q", version, name, got, s)
				}
				for _, j := range specJargon {
					if strings.Contains(s, j) {
						t.Errorf("%q says %q", s, j)
					}
				}
				if !strings.Contains(s, ". ") {
					t.Errorf("%q: no remedy sentence", s)
				}
			}
		}
	}
}

// A `platforms:` block's check is the operator's own text and is printed as
// written, even where its match is a shipped one.
func TestPlainSaysKeepsABlocksOwnText(t *testing.T) {
	c := ConfigCheck{Match: `authentication-order .*\bpassword\b`, Says: "our own words"}
	if got := PlainSays(c); got != "our own words" {
		t.Errorf("PlainSays %q", got)
	}
}

// The template check's finding and the group refusal say what is wrong and
// what to do without the spec's vocabulary.
func TestTemplateMessagesArePlain(t *testing.T) {
	for _, s := range []string{templateDriftSays, notInheritedWhy} {
		for _, j := range specJargon {
			if strings.Contains(s, j) {
				t.Errorf("%q says %q", s, j)
			}
		}
	}
	for _, w := range []string{"port49's reference has no such line", "everyone on that template",
		"load `port49 platform export --classes`"} {
		if !strings.Contains(templateDriftSays, w) {
			t.Errorf("templateDriftSays lacks %q", w)
		}
	}
}
