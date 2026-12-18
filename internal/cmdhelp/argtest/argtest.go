// Package argtest puts a secret where a person could type one by mistake, for the tests that every
// program's commands keep it out of what they print.
package argtest

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// Case is a command line with a secret in it, and where the secret is.
type Case struct {
	Where string
	Args  []string
}

// helpFlag is a flag in a command's --help, and the word for what it takes.
var helpFlag = regexp.MustCompile(`(?m)^  --?([a-z][a-z-]*)(?: (\S+))?$`)

// Secret is a value made now, as a person would paste one: a key or a token in hex, a generated
// password, or a token with the characters flags are made of.
func Secret(t *testing.T) []string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	h := hex.EncodeToString(b)
	return []string{h, "Pw" + h[:14] + "!", "nbt_" + h[:12] + "." + h[12:], "a-" + h}
}

// Cases is every place in a command line where an argument is not understood, with secret there. help
// is the command's --help. names is how many words the command takes, less than 0 for any number, and
// before is what to type first, so that a command that finds nothing wrong stops at once.
//
// A word the command understands is left out: a device's name, a file, an address. An error may show it.
func Cases(t *testing.T, help, secret string, names int, before ...string) []Case {
	t.Helper()
	var cases []Case
	add := func(where string, args ...string) {
		cases = append(cases, Case{where, append(append([]string{}, before...), args...)})
	}
	add("a flag's name", "--"+secret)
	add("a flag's name, one dash", "-"+secret)
	add("a flag's name, three dashes", "---"+secret)
	add("a flag's name and a value", "--"+secret+"=x")
	add("an unknown flag's value", "--password="+secret)
	add("a flag with no name", "--="+secret)
	flags := helpFlag.FindAllStringSubmatch(help, -1)
	if len(flags) == 0 && !strings.Contains(help, "Usage:") {
		t.Fatalf("no flag and no usage in:\n%s", help)
	}
	var words []string
	if names >= 0 {
		for range names {
			words = append(words, "x")
		}
		add("an extra word", append(words, secret)...)
		add("the second extra word", append(words, "y", secret)...)
		if names > 0 {
			add("a late flag's name", append(words, "--"+secret)...)
			add("an unknown late flag's value", append(words, "--password="+secret)...)
			add("a late word of one dash", append(words, "-", secret)...)
		}
	}
	for _, f := range flags {
		name, takes := f[1], f[2]
		if takes == "" { // a yes/no flag
			add("--"+name+"'s value", "--"+name+"="+secret)
			if names >= 0 {
				add("after --"+name, append([]string{"--" + name}, append(words, secret)...)...)
			}
			if names > 0 {
				add("a late --"+name+"'s value", append(words, "--"+name+"="+secret)...)
			}
		}
		if closed(takes) {
			add("--"+name, "--"+name, secret)
			add("--"+name+" with =", "--"+name+"="+secret)
		}
	}
	return cases
}

// closed is whether a flag takes a number, a length of time, a version or one of a few words, so that a
// secret there is not understood. Any other takes a name, a file or an address.
func closed(takes string) bool {
	return takes != "FILE|-" && strings.Contains(takes, "|") ||
		strings.Contains(" N DURATION int duration PORT SEQUENCE VERSION ", " "+takes+" ")
}

// Holds says where got shows secret, or "". A part of eight characters counts.
func Holds(got, secret string) string {
	for i := 0; i+8 <= len(secret); i++ {
		if at := strings.Index(got, secret[i:i+8]); at >= 0 {
			return fmt.Sprintf("%q", got[max(0, at-60):min(len(got), at+60)])
		}
	}
	return ""
}
