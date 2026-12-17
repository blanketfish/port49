package lab

import (
	"fmt"
	"strings"
	"testing"
)

// The values here are generated fakes. Failure messages name an index, never a
// value.

func ddFakeSecrets(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("fk%05dQx%05dZw", i, (i*7919)%100000)
	}
	return out
}

// A pool of thousands of secrets, whose forms pass Go's regexp size limit as one
// alternation, compiles without a panic and redacts each secret and a prefix.
func TestDeviceDebugRedactsALargeSecretPool(t *testing.T) {
	secrets := ddFakeSecrets(3000)
	forms := ddSecretForms(secrets)
	redact := ddRedactSecrets(forms)
	for _, i := range []int{0, 1, 1499, 2998, 2999} {
		s := secrets[i]
		for name, probe := range map[string]string{"whole": s, "prefix": s[:12]} {
			if got := redact("cfg " + probe + " end"); got != "cfg <redacted> end" {
				t.Errorf("secret %d: its %s form survived a large pool", i, name)
			}
		}
	}
	// every secret, in one line
	line := "x " + strings.Join(secrets, " | ") + " y"
	got := redact(line)
	for i, s := range secrets {
		if strings.Contains(got, s) {
			t.Errorf("secret %d survived the large pool", i)
			break
		}
	}
}

// A secret whose forms are split by the chunk limit is still redacted by each.
func TestDeviceDebugRedactionChunkBoundary(t *testing.T) {
	forms := ddSecretForms([]string{"fkBoundaryQx1"})
	// Pad the front with distinct filler so the chunk limit falls inside this
	// secret's forms: forms are sorted longest first, so filler of the same
	// length lands beside them.
	var padded []string
	n := 0
	for size := 0; size < ddRedactChunkBytes-200; n++ {
		f := fmt.Sprintf("zpad%06d%s", n, strings.Repeat("q", 40))
		padded = append(padded, f)
		size += len(f) + 1
	}
	all := append(append([]string{}, padded...), forms...)
	redact := ddRedactSecrets(all)
	for i, f := range forms {
		if got := redact("a " + f + " b"); got != "a <redacted> b" {
			t.Errorf("form %d of the straddling secret survived", i)
		}
	}
	for i := 0; i < len(padded); i += 50 {
		if got := redact("a " + padded[i] + " b"); got != "a <redacted> b" {
			t.Errorf("filler %d survived", i)
		}
	}
}

// Forms in separate chunks that overlap in the line merge into one redaction.
func TestDeviceDebugRedactionMergesOverlapAcrossChunks(t *testing.T) {
	// the filler keeps the two overlapping forms in different chunks
	forms := []string{"abcdef", strings.Repeat("m", ddRedactChunkBytes), "defghi"}
	redact := ddRedactSecrets(forms)
	if got := redact("x abcdefghi y"); got != "x <redacted> y" {
		t.Errorf("overlapping forms did not merge: %q", got)
	}
	if got := redact("x abcdef y defghi z"); got != "x <redacted> y <redacted> z" {
		t.Errorf("separate forms were not each redacted: %q", got)
	}
}

// A small list behaves as before: one alternation, leftmost and longest, case
// folded, the line kept otherwise.
func TestDeviceDebugRedactionSmallListUnchanged(t *testing.T) {
	redact := ddRedactSecrets([]string{"abcdef", "abc", "q.z"})
	cases := map[string]string{
		"x abcdef y":    "x <redacted> y",
		"x ABCDEF y":    "x <redacted> y",
		"x abc y":       "x <redacted> y",
		"x abcabc y":    "x <redacted><redacted> y",
		"x q.z qaz y":   "x <redacted> qaz y",
		"nothing here":  "nothing here",
		"":              "",
		"abcdefabcdef!": "<redacted><redacted>!",
	}
	for in, want := range cases {
		if got := redact(in); got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
	}
	if got := ddRedactSecrets(nil)("keep abc"); got != "keep abc" {
		t.Errorf("an empty list changed the line: %q", got)
	}
}

// An alternation Go cannot compile never panics: the function withholds the
// line. (A chunk limit of zero bytes is not reachable, so this checks the
// largest single form, which compiles alone.)
func TestDeviceDebugRedactionNeverPanicsOnHugeForm(t *testing.T) {
	huge := strings.Repeat("k", 200<<10)
	redact := ddRedactSecrets([]string{huge, "short1"})
	if got := redact("a short1 b"); got != "a <redacted> b" && got != ddRedacted {
		t.Errorf("a huge form changed what the redaction does: %q", got)
	}
}
