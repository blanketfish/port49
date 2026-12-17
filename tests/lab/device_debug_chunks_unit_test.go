package lab

import (
	"fmt"
	"strings"
	"testing"
	"time"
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

// A secret whose forms straddle the index/regexp split (forms of seven, eight
// and nine bytes, and one with a non-ASCII byte) is redacted by each matcher.
func TestDeviceDebugRedactionChunkBoundary(t *testing.T) {
	forms := []string{"fkbnd7q", "fkbnd8qx", "fkbnd9qxy", "fkbndéqxy"}
	redact := ddRedactSecrets(append(ddFakeSecrets(50), forms...))
	for i, f := range forms {
		if got := redact("a " + f + " b"); got != "a <redacted> b" {
			t.Errorf("form %d of the straddling secret survived", i)
		}
	}
}

// A form the index finds and one the regexp finds that overlap in the line
// merge into one redaction; separate ones are each redacted.
func TestDeviceDebugRedactionMergesOverlapAcrossChunks(t *testing.T) {
	forms := []string{"abcdefghi", "ghijk"} // indexed, regexp
	redact := ddRedactSecrets(forms)
	if got := redact("x abcdefghijk y"); got != "x <redacted> y" {
		t.Errorf("overlapping forms did not merge: %q", got)
	}
	if got := redact("x abcdefghi y ghijk z"); got != "x <redacted> y <redacted> z" {
		t.Errorf("separate forms were not each redacted: %q", got)
	}
}

// A form is matched in any case, whichever matcher holds it.
func TestDeviceDebugRedactionIsCaseInsensitive(t *testing.T) {
	forms := ddSecretForms([]string{"fkcase-secret-1"})
	redact := ddRedactSecrets(append(ddFakeSecrets(20), forms...))
	n := 0
	for i, f := range forms {
		if len(f) < 8 {
			continue
		}
		n++
		if got := redact("a " + strings.ToUpper(f) + " b"); got != "a <redacted> b" {
			t.Errorf("form %d survived in upper case", i)
		}
	}
	hexForm := ddHexForms([]string{"fkcase-secret-1"})[0]
	if got := redact("a " + strings.ToUpper(hexForm) + " b"); got != "a <redacted> b" {
		t.Errorf("an upper case hex form survived")
	}
	if n == 0 {
		t.Fatal("no form was long enough to test")
	}
}

// 12000 fake secrets, 1000 lines of about 200 bytes: the whole scrub is fast.
func TestDeviceDebugRedactionLargePoolIsFast(t *testing.T) {
	secrets := ddFakeSecrets(12000)
	forms := ddSecretForms(secrets) // not timed: the guard is the matcher, not the form list
	start := time.Now()
	redact := ddRedactSecrets(forms)
	leaks := 0
	for i := 0; i < 1000; i++ {
		line := fmt.Sprintf("aaa: %03d tacacs ctx %s %s", i, strings.Repeat("lorem ipsum dolor ", 8), secrets[(i*12)%12000])
		if got := redact(line); strings.Contains(got, secrets[(i*12)%12000]) {
			leaks++
		}
	}
	if leaks > 0 {
		t.Errorf("%d lines kept a secret", leaks)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the scrub took %v, want under 2s", d)
	} else {
		t.Logf("scrub of 12000 secrets, 1000 lines: %v", d)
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
