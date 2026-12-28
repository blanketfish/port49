package platform

import (
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/plainwords"
)

// Every set port49 has says in one plain line what it changed for a person's devices: `platform list`, the docs
// and the release notes print it, so a new set cannot ship without one.
func TestEverySetSaysWhatItChanged(t *testing.T) {
	var have []string
	for v := range setChanges {
		have = append(have, v)
	}
	slices.Sort(have)
	want := Sets()
	slices.Sort(want)
	if !slices.Equal(have, want) {
		t.Fatalf("setChanges has %v, Sets() has %v", have, want)
	}
	for _, v := range Sets() {
		line := SetChange(v)
		switch {
		case !strings.HasSuffix(line, "."):
			t.Errorf("set %s: %q does not end with a full stop", v, line)
		case strings.ContainsAny(line, "\r\n"):
			t.Errorf("set %s: the line has a line break", v)
		case len(line) > 120:
			t.Errorf("set %s: the line is %d characters, at most 120", v, len(line))
		}
		if words := plainwords.Find(line); len(words) > 0 {
			t.Errorf("set %s: %q has words that are not plain: %v", v, line, words)
		}
	}
	if SetChange("9.9.9") != "" {
		t.Error("a set port49 does not have has a line")
	}
}
