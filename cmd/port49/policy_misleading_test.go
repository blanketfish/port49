package main

// What `policy test` and `policy diff` say about words that read as another and hidden characters.

import (
	"encoding/base64"
	"strings"
	"testing"
)

const (
	polDeny     = `deny: ["configure **"]`
	polGuard    = `  - {name: core_guard, match: {site: core}, on_missing: include, attached_roles: {humans: [no_config]}}`
	polNoConfig = `  - {name: no_config, deny: ["configure **"]}`
	polJuniors  = `{name: juniors, principal: ["user:junior@example.com"], username: junior,`
)

func polTest(t *testing.T, body, inv string) (int, string) {
	t.Helper()
	return polRun(t, "policy", "test", "--policy", polFile(t, "policy.yaml", body), "--inventory", polFile(t, "inv.yaml", inv))
}

func polDiff(t *testing.T, old, new string) (int, string) {
	t.Helper()
	return polRun(t, "policy", "diff", "--old", polFile(t, "old.yaml", old), "--new", polFile(t, "new.yaml", new), "--inventory", polFile(t, "inv.yaml", polInv))
}

func TestPolicyDiffPassesTheChangeThatRemovesAMisleadingLetter(t *testing.T) {
	bad := polEdit(t, polDeny, "deny: [\"c\u043enfigure **\"]")
	if code, out := polDiff(t, bad, polBase); code != 0 {
		t.Errorf("the change that only takes the letter out exits %d:\n%s", code, polASCII(out))
	}
}

func TestPolicyTestPassesHonestNamesInAnyLanguage(t *testing.T) {
	for _, v := range []string{"Z\u00fcrich DC1", "S\u00e3o Paulo", "\u6771\u4eac", "\u041c\u043e\u0441\u043a\u0432\u0430"} {
		body := strings.ReplaceAll(polBase, "match: {site: core}", `match: {site: "`+v+`"}`)
		if code, _ := polTest(t, body, strings.ReplaceAll(polInv, "site: core", `site: "`+v+`"`)); code != 0 {
			t.Errorf("site %s, spelled as the inventory has it: exit %d", polASCII(v), code)
		}
	}
	for _, g := range []string{"CN=R\u00e9seau,DC=example,DC=com", "CN=\u0410\u0434\u043c\u0438\u043d\u0438\u0441\u0442\u0440\u0430\u0442\u043e\u0440\u044b,DC=example,DC=com"} {
		if code, _ := polTest(t, polEdit(t, polJuniors, `{name: juniors, group: "`+g+`",`), polInv); code != 0 {
			t.Errorf("group %s: exit %d", polASCII(g), code)
		}
	}
	// The other side: a look-alike in a word that is otherwise ASCII still fails.
	if code, _ := polTest(t, polEdit(t, "{name: core_guard, match: {site: core}", "{name: core_guard, match: {site: c\u043ere}"), polInv); code == 0 {
		t.Error("a look-alike site passes")
	}
}

func TestPolicyTestPassesHonestCommentsInAnyLanguage(t *testing.T) {
	for name, v := range map[string]string{"Persian": "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "Hindi": "\u0915\u094d\u200d\u0937", "Arabic with marks": "\u200f\u0635\u0644\u0627\u062d\u064a\u0627\u062a\u200f",
		"joined emoji": "\U0001f468\u200d\U0001f4bb", "soft hyphen": "Netzwerk\u00adverwaltung"} {
		if code, _ := polTest(t, "# "+v+"\n"+polBase, polInv); code != 0 {
			t.Errorf("a comment in %s: exit %d", name, code)
		}
	}
	if code, _ := polTest(t, "# \u202e\n"+polBase, polInv); code == 0 {
		t.Error("an override passes")
	}
}

func TestPolicyToolsCheckARegexRule(t *testing.T) {
	body := polEdit(t, polDeny, "deny: [\"configure **\", \"/^(r\u0435load|reb\u043eot)$/ **\"]") +
		"  - {subject: seniors, device: core-01, command: \"r\u0435load\", expect: deny}\n"
	if code, _ := polTest(t, body, polInv); code == 0 {
		t.Error("policy test passes a regex deny that no reload meets")
	}
	if code, _ := polDiff(t, polBase, body); code == 0 {
		t.Error("policy diff passes it")
	}
}

func TestCharacterMessagesNameThePlaceAndNeverQuoteTheRule(t *testing.T) {
	_, out := polTest(t, polEdit(t, polDeny, "deny: [\"configure **\", \"snmp-serv\u0435r community plazawert ro\"]"), polInv)
	if strings.Contains(out, "plazawert") {
		t.Error("the community is printed")
	}
	_, out = polTest(t, polEdit(t, polDeny, "deny: [\"c\u043enfigure **\"]"), polInv)
	if strings.Contains(out, "redacted") {
		t.Errorf("the message is garbled:\n%s", polASCII(out))
	}
}

func TestPolicyTestFindsALineBreakHiddenInAComment(t *testing.T) {
	for name, brk := range map[string]string{"U+0085": "\u0085", "a bare carriage return": "\r"} {
		body := polEdit(t, "grants:\n", "grants: # reviewed "+brk+"  - {subject: juniors, scope: core, roles: [admin]}\n")
		if code, _ := polTest(t, body, polInv); code == 0 {
			t.Errorf("%s: a grant in what reads as a comment passes", name)
		}
	}
	if code, out := polTest(t, strings.ReplaceAll(polBase, "\n", "\r\n"), polInv); code != 0 {
		t.Errorf("CRLF: %s", out)
	}
}

func TestPolicyTestFailsATestThatTypesTheLetter(t *testing.T) {
	body := polEdit(t, `permit: ["show **"]}`, `permit: ["show **", "configure **"]}`, `attached_roles: {humans: [no_config]}`, `attached_roles: {humans: []}`) +
		"  - {subject: juniors, device: core-01, command: \"c\u043enfigure terminal\", expect: deny}\n"
	if code, _ := polTest(t, body, polInv); code == 0 {
		t.Error("a test that proves nothing passes, and nothing says why")
	}
}

func TestPolicyTestChecksWhatTheLoaderRead(t *testing.T) {
	for name, body := range map[string]string{
		"!!binary":            polEdit(t, polDeny, `deny: [!!binary "`+base64.StdEncoding.EncodeToString([]byte("c\u043enfigure **"))+`"]`),
		"an alias as the key": polEdit(t, polNoConfig, "  - {name: &k deny, privilege: readonly, permit: [\"show **\"]}\n  - {name: no_config, *k : [\"c\u043enfigure **\"]}"),
	} {
		if code, _ := polTest(t, body, polInv); code == 0 {
			t.Errorf("%s: a deny with the letter passes", name)
		}
	}
}

func TestPolicyTestFailsTwoRolesThatReadTheSame(t *testing.T) {
	if code, _ := polTest(t, polEdit(t, polNoConfig, "  - {name: r\u0435ad_only, privilege: admin, permit: [\"**\"]}\n"+polNoConfig), polInv); code == 0 {
		t.Error("a second role that reads read_only passes")
	}
}

func TestCharacterMessagesNameTheLineOfTheLetter(t *testing.T) {
	folded := polEdit(t, polNoConfig, "  - name: no_config\n    deny:\n      - >-\n        configure\n        term\u200binal\n        **")
	_, out := polTest(t, folded, polInv)
	if n := strings.Count(out, "characters: line"); n != 1 || !strings.Contains(out, "characters: line 17:") {
		t.Errorf("one character on line 17, said %d times:\n%s", n, polASCII(out))
	}
	_, out = polTest(t, polEdit(t, "{name: core_guard, match: {site: core}", "{name: core_guard, match: {site: [core, \"l\u0430b\"]}"), polInv)
	if strings.Contains(out, "the scope selects no device") {
		t.Error("says the scope selects no device, and it selects core-01")
	}
	_, out = polTest(t, polEdit(t, "{name: core_guard, match: {site: core}", "{name: core_guard, match: {\"s\u0456te\": core}"), polInv)
	if strings.Contains(out, "what it delivers does not apply") {
		t.Error("says the deny doesn't apply, and on_missing: include gives it to every device")
	}
}

// A policy in any language passes both tools: names, groups, sites, comments and reasons that are honest.
func TestPolicyToolsPassHonestPoliciesInAnyLanguage(t *testing.T) {
	const crlf = "\r\n"
	type c struct{ name, body, inv string }
	zurich := strings.ReplaceAll(polInv, "site: core", `site: "Z\u00fcrich DC1"`)
	site := func(v string) string {
		return strings.Replace(strings.Replace(polBase, "{name: core, match: {site: core}", "{name: core, match: {site: \""+v+"\"}", 1), "{name: core_guard, match: {site: core}", "{name: core_guard, match: {site: \""+v+"\"}", 1)
	}
	inv := func(v string) string { return strings.ReplaceAll(polInv, "site: core", "site: \""+v+"\"") }
	comment := func(v string) string { return "# " + v + "\n" + polBase }
	group := func(v string) string {
		return strings.Replace(polBase, `{name: juniors, principal: ["user:junior@example.com"], username: junior, token_ttl: 60s, api: [revoke_others]}`, `{name: juniors, group: "`+v+`", token_ttl: 60s, api: [revoke_others]}`, 1)
	}
	for _, c := range []c{
		{"control", polBase, polInv},
		{"a joined emoji and a flag in a comment", comment("\U0001f468\u200d\U0001f4bb \U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f"), polInv},
		{"byte order mark", "\ufeff" + polBase, polInv},
		{"CRLF", strings.ReplaceAll(polBase, "\n", crlf), polInv},
		{"byte order mark and CRLF", "\ufeff" + strings.ReplaceAll(polBase, "\n", crlf), polInv},
		{"comment in Hebrew", comment("\u05d4\u05e8\u05e9\u05d0\u05d5\u05ea \u05dc\u05e6\u05d5\u05d5\u05ea"), polInv},
		{"comment in Arabic with a right-to-left mark", comment("\u0635\u0644\u0627\u062d\u064a\u0627\u062a \u200f(core)\u200f"), polInv},
		{"comment in Persian with zero width non-joiners", comment("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"), polInv},
		{"comment in Hindi with a zero width joiner", comment("\u0915\u094d\u200d\u0937"), polInv},
		{"comment with a plain emoji", comment("\u26a0\ufe0f don't touch \U0001f525"), polInv},
		{"comment with a joined emoji (person at a computer)", comment("on call: \U0001f468\u200d\U0001f4bb"), polInv},
		{"comment with the flag of Scotland", comment("\U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f"), polInv},
		{"comment with a soft hyphen from a web page", comment("Netzwerk\u00adverwaltung"), polInv},
		{"comment in Arabic with a year sign (visible)", comment("\u0601 2026"), polInv},
		{"reason in Russian", strings.Replace(polBase, "{name: read_only,", "{name: read_only, reason: \"\u0422\u043e\u043b\u044c\u043a\u043e \u0447\u0442\u0435\u043d\u0438\u0435\",", 1), polInv},
		{"names in other languages", strings.NewReplacer("name: core,", "name: \"Z\u00fcrich\",", "scope: core,", "scope: \"Z\u00fcrich\",").Replace(polBase), polInv},
		{"site Zurich with u umlaut, as the inventory has it", site("Z\u00fcrich DC1"), zurich},
		{"site Sao Paulo with a tilde, as the inventory has it", site("S\u00e3o Paulo"), inv("S\u00e3o Paulo")},
		{"site in Japanese, as the inventory has it", site("\u6771\u4eac"), inv("\u6771\u4eac")},
		{"site in Russian, as the inventory has it", site("\u041c\u043e\u0441\u043a\u0432\u0430"), inv("\u041c\u043e\u0441\u043a\u0432\u0430")},
		{"group with an accent", group("CN=R\u00e9seau,OU=Groupes,DC=example,DC=com"), polInv},
		{"group in German", group("CN=Netzwerk-B\u00fcro,OU=Gruppen,DC=example,DC=com"), polInv},
		{"group in Russian (Domain Admins)", group("CN=\u0410\u0434\u043c\u0438\u043d\u0438\u0441\u0442\u0440\u0430\u0442\u043e\u0440\u044b \u0434\u043e\u043c\u0435\u043d\u0430,DC=example,DC=com"), polInv},
		{"group with an accent, LDAP escaped", group(`CN=R\\C3\\A9seau,OU=Groupes,DC=example,DC=com`), polInv},
		{"permit for a description with an umlaut", strings.Replace(polBase, `permit: ["show **"]`, `permit: ["show **", "show interfaces description Z`+"\u00fc"+`rich"]`, 1), polInv},
	} {
		if c.body == polBase && c.name != "control" {
			t.Fatalf("%s: nothing changed", c.name)
		}
		pol, dev := polFile(t, "policy.yaml", c.body), polFile(t, "inv.yaml", c.inv)
		code, out := polRun(t, "policy", "test", "--policy", pol, "--inventory", dev)
		dcode, _ := polRun(t, "policy", "diff", "--old", pol, "--new", pol, "--inventory", dev)
		if code != 0 || dcode != 0 {
			t.Errorf("%s: policy test exits %d, policy diff with itself %d:\n%s", c.name, code, dcode, polASCII(out))
		}
	}
}

// The change that takes a misleading letter out of a regex deny, or out of a deny that a wide permit meets, is no widening.
func TestPolicyDiffPassesTheRepairOfARegexDeny(t *testing.T) {
	for name, deny := range map[string]string{"a regex deny": `"/^(r\u0435load|reboot)$/ **"`, "a word and a regex": `"configure **", "/^c\u043enf(igure|ig)$/ **"`} {
		bad := polEdit(t, polDeny, `deny: [`+deny+`]`)
		good := polEdit(t, polDeny, strings.NewReplacer(`\u0435`, "e", `\u043e`, "o").Replace(`deny: [`+deny+`]`))
		if code, out := polDiff(t, bad, good); code != 0 {
			t.Errorf("%s: exit %d\n%s", name, code, polASCII(out))
		}
	}
}
