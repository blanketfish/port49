package port49d

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/policy"
)

func linesOf(t *testing.T, body string) string {
	t.Helper()
	pol, err := policy.Parse([]byte(body), policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range policyLines(pol, time.Now()) {
		got = append(got, l.text)
	}
	return strings.Join(got, "\n")
}

const linesBody = "platform_set: 1.4.0\n" +
	"scopes: [{name: all_devices, match: {}}]\n" +
	"subjects: [{name: ops, principal: \"user:ops@example.com\", username: ops, token_ttl: 60s, api: [revoke_others]}]\n" +
	"grants: [{subject: ops, scope: all_devices, roles: [admin]}]\n"

// A policy with a letter that only looks like an ASCII one still loads, and the start and every reload say so in one line,
// without the rule: an upgrade must never stop a running install.
func TestPolicyLinesSayALookAlikeLetterAndStillLoad(t *testing.T) {
	all := linesOf(t, linesBody+"roles: [{name: no_config, deny: [\"\u0441onfigure **\"]}, {name: admin, privilege: admin, permit: [\"**\"]}]\n")
	if !strings.Contains(all, "policy: characters: line 5: role `no_config`, deny rule 1, word 1 has a letter that looks like `c` but isn't one (U+0441)") {
		t.Fatalf("lines:\n%s", all)
	}
	if strings.Contains(all, "onfigure") || strings.ContainsRune(all, '\u0441') {
		t.Errorf("the line quotes the rule:\n%s", all)
	}
}

// A scope whose name holds an escape sequence is named by its place, never by the name.
func TestPolicyLinesNameAScopeWithAnEscapeSequenceByItsPlace(t *testing.T) {
	all := linesOf(t, "platform_set: 1.4.0\nscopes: [{name: all_devices, match: {}}, {name: \"g\\e[2Kx\", match: {\"s\u0456te\": core}}]\n"+
		"roles: [{name: admin, privilege: admin, permit: [\"**\"]}]\n"+
		"subjects: [{name: ops, principal: \"user:ops@example.com\", username: ops, token_ttl: 60s, api: [revoke_others]}]\n"+
		"grants: [{subject: ops, scope: all_devices, roles: [admin]}]\n")
	if !strings.Contains(all, "scope 2, match key 1 has a letter") || strings.Contains(all, "\x1b") || strings.Contains(all, "2Kx") || strings.ContainsRune(all, '\u0456') {
		t.Errorf("lines:\n%q", all)
	}
}

// A policy with a letter in many rules says three of them and a count.
func TestPolicyLinesCapTheCharacterLines(t *testing.T) {
	var roles []string
	for i := range 40 {
		roles = append(roles, fmt.Sprintf("{name: r%d, deny: [\"\u0441onfigure %d\"]}", i, i))
	}
	all := linesOf(t, linesBody+"roles: [{name: admin, privilege: admin, permit: [\"**\"]}, "+strings.Join(roles, ", ")+"]\n")
	if n := strings.Count(all, "policy: characters:"); n != 4 || !strings.Contains(all, "characters: and 37 more; run `port49 policy test`") {
		t.Errorf("%d lines:\n%s", n, all)
	}
}
