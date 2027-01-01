package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fixture's no_reload deny, with a Cyrillic letter in place of the first c of `configure`.
func lookAlikeDeny(t *testing.T, pol string) {
	t.Helper()
	raw := readFile(t, pol)
	body := strings.Replace(string(raw), "deny: [reload **]", "deny: [reload **, \"\u0441onfigure **\"]", 1)
	if body == string(raw) {
		t.Fatal("fixture has no deny to edit")
	}
	if err := os.WriteFile(pol, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyTestFailsALookAlikeInADeny(t *testing.T) {
	pol, inv := policyFixture(t)
	lookAlikeDeny(t, pol)
	var out, errb bytes.Buffer
	code := run([]string{"policy", "test", "--policy", pol, "--inventory", inv}, &out, &errb)
	got := out.String()
	if code != 1 || !strings.Contains(got, "characters: line 6: role `no_reload`, deny rule 2, word 1 has a letter that looks like `c` but isn't one "+
		"(U+0441). No device sends it, so this word never matches. Type the word again.") {
		t.Fatalf("code %d\n%s%s", code, got, errb.String())
	}
	if strings.ContainsRune(got+errb.String(), '\u0441') {
		t.Error("the letter is printed raw")
	}
}

func TestPolicyDiffFailsALookAlikeInTheNewFileOnly(t *testing.T) {
	oldPol, inv := policyFixture(t)
	newPol := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(newPol, readFile(t, oldPol), 0o600); err != nil {
		t.Fatal(err)
	}
	lookAlikeDeny(t, newPol)
	var out, errb bytes.Buffer
	if code := run([]string{"policy", "diff", "--old", oldPol, "--new", newPol, "--inventory", inv}, &out, &errb); code != 1 ||
		!strings.Contains(out.String(), "REFUSED: characters: line 6: role `no_reload`, deny rule 2, word 1") {
		t.Fatalf("code %d\n%s%s", code, out.String(), errb.String())
	}
	// The file that is in force holds the letter; the file that replaces it does not.
	out.Reset()
	if code := run([]string{"policy", "diff", "--old", newPol, "--new", oldPol, "--inventory", inv}, &out, &errb); code != 0 {
		t.Fatalf("code %d\n%s%s", code, out.String(), errb.String())
	}
}

func TestPolicyTestFailsAnInvisibleCharacterInAComment(t *testing.T) {
	pol, inv := policyFixture(t)
	raw := readFile(t, pol)
	if err := os.WriteFile(pol, append([]byte("# reviewed \u202e\n"), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"policy", "test", "--policy", pol, "--inventory", inv}, &out, &errb); code != 1 ||
		!strings.Contains(out.String(), "characters: line 1: the file has a character that changes the reading direction (U+202E)") {
		t.Fatalf("code %d\n%s%s", code, out.String(), errb.String())
	}
}
