package ci

import (
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// port49 has several keys, and a reader must know which one a sentence means. Each has one name: TACACS+ key,
// encryption key, sign-in key, touch key, SSH host key, inventory signing key, a certificate's private key. The
// names below were other words for the first two, so they can't come back.
var oldKeyName = regexp.MustCompile(`(?i)(?:^|[^-\w])((?:shared|device|sealing) keys?)\b`)

// labText is text taken from the lab's own notes, which keep the words of their day.
var labText = regexp.MustCompile(`^docs/site/(?:agents/lab-register\.md$|_snippets/evidence/)|^docs/(?:qualification|qualified-platforms|deployment-design)\.md$`)

func TestEachKeyHasOneName(t *testing.T) {
	out, err := exec.Command("git", "-C", repoRoot, "ls-files", "-z").Output()
	if err != nil {
		t.Skipf("no git: %v", err)
	}
	files := 0
	for _, f := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		reader := readerFiles.MatchString(f) || strings.HasPrefix(f, "internal/docgen/descriptions/")
		if !reader || labText.MatchString(f) || !linkFiles.MatchString(f) {
			continue
		}
		files++
		for i, l := range strings.Split(readFile(t, filepath.Join(repoRoot, filepath.FromSlash(f))), "\n") {
			if m := oldKeyName.FindStringSubmatch(l); m != nil {
				t.Errorf("%s:%d says %q: write TACACS+ key, or encryption key for the one port49 encrypts its records with", f, i+1, m[1])
			}
		}
	}
	if files < 100 {
		t.Fatalf("read only %d files, so this check looks in the wrong place", files)
	}
	for _, s := range goStringLiterals(t) {
		if m := oldKeyName.FindStringSubmatch(s); m != nil {
			t.Errorf("a message of port49 says %q (write TACACS+ key or encryption key): %.80q", m[1], s)
		}
	}
	for _, s := range []string{"Rotate a device key", "Shared keys are", "the sealing key"} {
		if !oldKeyName.MatchString(s) {
			t.Errorf("the check does not see %q", s)
		}
	}
	if oldKeyName.MatchString("a wireless pre-shared key, a single-device key, the TACACS+ key") {
		t.Error("the check sees an old name where there is none")
	}
}
