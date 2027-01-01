package policy

import (
	"strings"
	"testing"
)

func charactersOf(t *testing.T, replace, with string) []CharacterIssue {
	t.Helper()
	body := strings.Replace(good, replace, with, 1)
	if body == good {
		t.Fatalf("%q is not in the fixture", replace)
	}
	return mustParse(t, body).Characters()
}

func lineOf(body, needle string) int {
	return strings.Count(body[:strings.Index(body, needle)], "\n") + 1
}

func TestCharactersNameThePlaceAndTheLetter(t *testing.T) {
	issues := charactersOf(t, "deny: [reload **, write erase **]", "deny: [\"reload **\", \"\u0441onfigure **\"]")
	if len(issues) != 1 {
		t.Fatalf("issues = %v", issues)
	}
	if want := lineOf(good, "no_disruptive"); issues[0].Line != want {
		t.Errorf("line = %d, want %d", issues[0].Line, want)
	}
	for _, s := range []string{"role `no_disruptive`, deny rule 2, word 1", "looks like `c` but isn't one (U+0441)", "never matches", "Type the word again"} {
		if !strings.Contains(issues[0].Message, s) {
			t.Errorf("message lacks %q: %s", s, issues[0].Message)
		}
	}
	if strings.ContainsRune(issues[0].Message, '\u0441') || strings.Contains(issues[0].Message, "onfigure") {
		t.Errorf("the message quotes the rule or the letter: %s", issues[0].Message)
	}
}

func TestCharactersReadWhatTheLoaderRead(t *testing.T) {
	issues := charactersOf(t, "deny: [reload **, write erase **]", `deny: ["reload **", "\u0441onfigure **"]`)
	if len(issues) != 1 || !strings.Contains(issues[0].Message, "U+0441") {
		t.Fatalf("issues = %v", issues)
	}
}

func TestCharactersCoverEveryPlaceThatReadsLikeAnotherWord(t *testing.T) {
	for name, tc := range map[string]struct{ from, to, want string }{
		"permit":      {"permit: [show **, terminal length *]", "permit: [\"show r\u0435sults\"]", "permit rule 1, word 2"},
		"pipe":        {`pipe: {permit: ["**"]}`, "pipe: {permit: [\"gr\u0435p *\"]}", "pipe permit rule 1, word 1"},
		"regex":       {"deny: [reload **, write erase **]", "deny: [\"/^(r\u0435load|reboot)$/ **\"]", "deny rule 1, word 1"},
		"scope value": {"match: {site: [dc1, dc2], role: [leaf, spine]}", "match: {site: [dc1, \"d\u04412\"], role: [leaf, spine]}", "scope `dc_fabric`, match `site`, value 2"},
		"scope key":   {"match: {site: [dc1, dc2], role: [leaf, spine]}", "match: {\"s\u0456te\": [dc1, dc2], role: [leaf, spine]}", "match key"},
		"group":       {"CN=netops-admins,", "CN=n\u0435tops-admins,", "subject `netops_admins`, group"},
		"role name":   {"  - {name: no_disruptive,", "  - {name: r\u0435ad_only, privilege: admin, permit: [\"**\"]}\n  - {name: no_disruptive,", "role 3, name has a letter"},
		"test":        {`command: "show version"`, "command: \"sh\u043ew version\"", "test 1, command, word 1"},
	} {
		issues := charactersOf(t, tc.from, tc.to)
		if len(issues) == 0 || !strings.Contains(issues[0].Message, tc.want) {
			t.Errorf("%s: want %q in %v", name, tc.want, issues)
		}
	}
}

func TestCharactersLeaveHonestTextAlone(t *testing.T) {
	for name, text := range map[string]string{
		"umlaut in a value": "match: {site: [dc1, \"Z\u00fcrich DC1\"], role: [leaf, spine]}",
		"Russian value":     "match: {site: [dc1, \"\u041c\u043e\u0441\u043a\u0432\u0430\"], role: [leaf, spine]}",
		"Persian joiner":    "match: {site: [dc1, \"\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645\"], role: [leaf, spine]}",
	} {
		if issues := charactersOf(t, "match: {site: [dc1, dc2], role: [leaf, spine]}", text); len(issues) != 0 {
			t.Errorf("%s: %v", name, issues)
		}
	}
	for _, rules := range []string{`["description **", "banner **", "show /z\u00fcrich/"]`, `["show **", "interface /^eth[0-9]+$/"]`} {
		if issues := charactersOf(t, "deny: [reload **, write erase **]", "deny: "+rules); len(issues) != 0 {
			t.Errorf("%s: %v", rules, issues)
		}
	}
	body := "\ufeff# Z\u00fcrich \u00a9 \u05d4\u05e8 \U0001f468\u200d\U0001f4bb \u200f\n" + good
	if issues := mustParse(t, body).Characters(); len(issues) != 0 {
		t.Errorf("comments: %v", issues)
	}
}

func TestCharactersFindWhatReordersOrHidesALineBreakAnywhere(t *testing.T) {
	for name, c := range map[string]rune{"override": '\u202e', "isolate": '\u2067', "next line": '\u0085', "line separator": '\u2028', "carriage return": '\r'} {
		end := "\n"
		if c == '\u0085' || c == '\u2028' || c == '\r' {
			end = "" // the break itself ends the comment line
		}
		issues := charactersOf(t, "scopes:\n", "# a comment "+string(c)+end+"scopes:\n")
		if len(issues) != 1 || issues[0].Line != 2 {
			t.Errorf("%s: %v", name, issues)
			continue
		}
		if strings.ContainsRune(issues[0].Message, c) {
			t.Errorf("%s printed raw", name)
		}
	}
	if issues := mustParse(t, strings.ReplaceAll(good, "\n", "\r\n")).Characters(); len(issues) != 0 {
		t.Errorf("CRLF: %v", issues)
	}
	// In a scalar a YAML escape wrote.
	if issues := charactersOf(t, "  - {name: no_disruptive,", `  - {name: other, reason: "\u202e", deny: [reload **]}`+"\n  - {name: no_disruptive,"); len(issues) != 1 {
		t.Errorf("escaped override: %v", issues)
	}
}

func TestCharactersSayAnInvisibleLetterOnceOnItsOwnLine(t *testing.T) {
	issues := charactersOf(t, "  - {name: no_disruptive, deny: [reload **, write erase **]}",
		"  - name: no_disruptive\n    deny:\n      - >-\n        reload\n        te\u200brm\n        **")
	if len(issues) != 1 || issues[0].Line != lineOf(good, "no_disruptive")+4 {
		t.Fatalf("%v (want line %d)", issues, lineOf(good, "no_disruptive")+4)
	}
}

// A deny that arrives through a merge key or an alias is found, on the line where it is written.
func TestCharactersFindARuleThatArrivesThroughAMergeKeyOrAnAlias(t *testing.T) {
	body := strings.Replace(good, "  - {name: no_disruptive, deny: [reload **, write erase **]}",
		"  - &d {name: other, deny: [\"c\u043enfigure **\"]}\n  - {<<: *d, name: no_disruptive}", 1)
	issues := mustParse(t, body).Characters()
	// The merged role says it, and so does the role that holds the text.
	if len(issues) == 0 || issues[0].Line != lineOf(body, "&d") {
		t.Fatalf("%v (want line %d)", issues, lineOf(body, "&d"))
	}
	for _, i := range issues {
		if !strings.Contains(i.Message, "deny rule 1") {
			t.Errorf("%s", i.Message)
		}
	}
}
