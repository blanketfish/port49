package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// `policy test` says once per subject that enable is on and a grant has no
// max_privilege. It is a note: the exit code is the one the tests give.
func TestPolicyTestNotesEnableWithoutALimit(t *testing.T) {
	pol, inv := policyFixture(t)
	body := string(readFile(t, pol))
	body = strings.Replace(body, `username: ops, token_ttl: 60s,`, `username: ops, token_ttl: 60s, enable: auto,`, 1)
	body = strings.Replace(body, `username: noc, token_ttl: 60s}`, `username: noc, token_ttl: 60s, enable: token}`, 1)
	if err := os.WriteFile(pol, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := run([]string{"policy", "test", "--policy", pol, "--inventory", inv}, &out, &errb)
	if code != 0 {
		t.Fatalf("a note changed the exit code: %d\n%s%s", code, out.String(), errb.String())
	}
	for _, who := range []string{"ops", "noc"} {
		if n := strings.Count(out.String(), "note: "+who+" has enable"); n != 1 {
			t.Errorf("%s: %d notes, want 1\n%s", who, n, out.String())
		}
	}
	if !strings.Contains(out.String(), "enable: auto and no max_privilege on leaf-01: with any password, enable gives level 15 there.") {
		t.Errorf("the note does not say what to expect\n%s", out.String())
	}
}

func TestPolicyTestSaysNothingWhenEnableIsOffOrLimited(t *testing.T) {
	pol, inv := policyFixture(t)
	var out, errb bytes.Buffer
	if code := run([]string{"policy", "test", "--policy", pol, "--inventory", inv}, &out, &errb); code != 0 {
		t.Fatalf("code %d\n%s%s", code, out.String(), errb.String())
	}
	if strings.Contains(out.String(), "max_privilege: ") || strings.Contains(out.String(), "has enable") {
		t.Errorf("a note without cause\n%s", out.String())
	}
}

// Another grant that sets the limit on the same device holds the session at
// it, so there is nothing to say; the session line says max_privilege
// readonly.
func TestPolicyTestSaysNothingWhereAnotherGrantLimitsEnable(t *testing.T) {
	pol, inv := policyFixture(t)
	body := string(readFile(t, pol))
	body = strings.Replace(body, `username: noc, token_ttl: 60s}`, `username: noc, token_ttl: 60s, enable: auto}`, 1)
	body = strings.Replace(body, "  - {subject: noc, scope: all_devices, roles: [read_only, no_reload]}\n",
		"  - {subject: noc, scope: all_devices, roles: [read_only], max_privilege: readonly}\n"+
			"  - {subject: noc, scope: all_devices, roles: [no_reload]}\n", 1)
	if err := os.WriteFile(pol, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	run([]string{"policy", "test", "--policy", pol, "--inventory", inv}, &out, &errb)
	if strings.Contains(out.String(), "note: noc has enable") {
		t.Errorf("a note where the limit holds\n%s", out.String())
	}
}
