package lab

import (
	"errors"
	"fmt"
	"regexp"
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
func TestDeviceDebugRedactionIndexRegexpBoundary(t *testing.T) {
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
func TestDeviceDebugRedactionMergesIndexAndRegexpOverlap(t *testing.T) {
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

// A huge indexed form never reaches the regexp and still redacts.
func TestDeviceDebugRedactionHugeFormIsIndexed(t *testing.T) {
	huge := strings.Repeat("k", 200<<10)
	redact := ddRedactSecrets([]string{huge, "short1"})
	if got := redact("a short1 b " + huge); got != "a <redacted> b <redacted>" {
		t.Errorf("a huge form changed what the redaction does: %q", got)
	}
}

// A regexp that does not compile never panics: every line is withheld.
func TestDeviceDebugRedactionCompileFailureWithholdsEveryLine(t *testing.T) {
	orig := ddCompileRedact
	t.Cleanup(func() { ddCompileRedact = orig })
	ddCompileRedact = func(string) (*regexp.Regexp, error) { return nil, errors.New("too big") }
	redact := ddRedactSecrets([]string{"short1", "abcdefgh123"})
	for _, in := range []string{"a short1 b", "nothing here", ""} {
		if got := redact(in); got != ddRedacted {
			t.Errorf("redact(%q) = %q, want the line withheld", in, got)
		}
	}
}

// Overlapping occurrences of two forms never leave a piece of either: the
// first probe has a regexp form that moves the combined scan past an indexed
// form; the second two indexed forms that overlap; the last two regexp forms
// that overlap, which a non-overlapping regexp advance would leave a tail of.
func TestDeviceDebugRedactionOverlappingFormsLeaveNoTail(t *testing.T) {
	cases := []struct {
		name  string
		forms []string
		line  string
		want  string
	}{
		{"regexp then indexed", []string{"qrst", "stuvwxyz01", "0123456789abcdefghij"}, "qrstuvwxyz0123456789abcdefghij", "<redacted>"},
		{"indexed then indexed", []string{"abcdefghij", "efghijklmnopqrstuvwxyz"}, "abcdefghijklmnopqrstuvwxyz", "<redacted>"},
		{"indexed hides regexp", []string{"abcdefghij", "ghijklm"}, "abcdefghijklm", "<redacted>"},
		// Two regexp forms that overlap: the regexp scan must try every start.
		{"regexp then regexp", []string{"xxxxxxxxqr", "qrst", "stuvw"}, "xxxxxxxxqrstuvw", "<redacted>"},
	}
	for _, c := range cases {
		if got := ddRedactSecrets(c.forms)(c.line); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// Forms given shortest first (a bucket the sort must order) still redact whole.
func TestDeviceDebugRedactionBucketsAreSortedLongestFirst(t *testing.T) {
	redact := ddRedactSecrets([]string{"abcdefgh12", "abcdefgh1234567"})
	if got := redact("x abcdefgh1234567 y"); got != "x <redacted> y" {
		t.Errorf("a shorter form in the bucket left a tail: %q", got)
	}
}

// A line with U+017F or U+212A, which (?i) folds to s and k, is withheld whole
// when the index is in use.
func TestDeviceDebugRedactionWithholdsFoldAmbiguousLines(t *testing.T) {
	redact := ddRedactSecrets([]string{"fakesecret1", "short1"})
	for _, in := range []string{"a fakeſecret1 b", "a faKesecret1 b"} {
		if got := redact(in); got != ddRedacted {
			t.Errorf("redact(%q) = %q, want the line withheld", in, got)
		}
	}
	if got := redact("a fakesecret1 b"); got != "a <redacted> b" {
		t.Errorf("an ordinary line was withheld: %q", got)
	}
}

// A list of empty forms redacts nothing and does not panic.
func TestDeviceDebugRedactionEmptyFormsAreIdentity(t *testing.T) {
	if got := ddRedactSecrets([]string{""})("keep abc"); got != "keep abc" {
		t.Errorf("an empty form changed the line: %q", got)
	}
}

// One 20 KB line with a secret at each end redacts both, and fast.
func TestDeviceDebugRedactionLongLineIsFast(t *testing.T) {
	secrets := ddFakeSecrets(3000)
	forms := ddSecretForms(secrets)
	redact := ddRedactSecrets(forms)
	filler := strings.Repeat("lorem ipsum ", 1700)
	line := secrets[7] + filler + secrets[2999]
	start := time.Now()
	got := redact(line)
	if strings.Contains(got, secrets[7]) || strings.Contains(got, secrets[2999]) {
		t.Error("a secret survived in a long line")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("a 20 KB line took %v, want under 2s", d)
	} else {
		t.Logf("20 KB line: %v", d)
	}
}
