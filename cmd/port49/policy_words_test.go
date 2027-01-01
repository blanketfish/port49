package main

// What `policy test` and `policy diff` say about words that read as another: the strict rule for text typed for a device, the
// mild one for names, and what a diff counts.

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

// A deny that still stops some command counts when it is taken away, as it always did. A deny with no command that a device
// sends, or one that is in the new file with its words typed right, is no widening.
func TestPolicyDiffCountsADenyThatStillStopsACommand(t *testing.T) {
	const telnet = `"telnet **"`
	for name, c := range map[string]struct {
		old, new string
		want     int
		expands  bool
	}{
		"a word with the letter, taken away":                   {`"c\u043enfigure **"`, ``, 1, true},
		"a word with the letter, typed right":                  {`"c\u043enfigure **"`, `"configure **"`, 0, false},
		"a literal word before a regex, taken away":            {`"c\u043enf /^(t|term)$/ **"`, ``, 1, true},
		"one word of a regex with the letter, taken away":      {`"/^(reload|reb\u043e\u043et)$/ **"`, ``, 1, true},
		"one word of a regex with the letter, typed right":     {`"/^(reload|reb\u043e\u043et)$/ **"`, `"/^(reload|reboot)$/ **"`, 0, false},
		"a no-break hyphen in one word of a regex, taken away": {`"copy /^(running-config|startup\u2011config)$/ **"`, ``, 1, true},
	} {
		deny := func(rules string) string {
			if rules == "" {
				return polEdit(t, polDeny, `deny: [`+telnet+`]`)
			}
			return polEdit(t, polDeny, `deny: [`+telnet+`, `+rules+`]`)
		}
		code, out := polDiff(t, deny(c.old), deny(c.new))
		if code != c.want || c.expands && !strings.Contains(out, "EXPANDS:") {
			t.Errorf("%s: exit %d, want %d, and EXPANDS %v\n%s", name, code, c.want, c.expands, polASCII(out))
		}
	}
}

// Text typed for a device: every invisible character fails, and so does anything that reads as ASCII and is not.
func TestPolicyTestFailsWhatIsTypedForADeviceAndReadsAsAnother(t *testing.T) {
	for name, w := range map[string]string{
		"grapheme joiner": "con\u034ffigure", "variation selector": "con\ufe0ffigure", "variation selector 17": "con\U000e0100figure",
		"full-width hyphen": "running\uff0dconfig", "full-width digit": "vlan \uff11", "Roman numeral for c": "\u217donfigure",
		"mathematical c": "\U0001d41configure", "Armenian o": "rel\u0585ad", "Cyrillic k": "bloc\u043a",
		"Cyrillic, with one letter that is no look-alike":    "\u0440\u0435l\u043ead\u0442",
		"regex of look-alikes, beside a word with an accent": "/^(\u0441\u043e\u0440\u0443|\u00e9)$/",
	} {
		if _, out := polTest(t, polEdit(t, polDeny, `deny: ["`+w+` **"]`), polInv); !strings.Contains(out, "\ncharacters: ") {
			t.Errorf("deny, %s: not found", name)
		}
	}
	// The test command too: it proves nothing if it types the look-alike.
	body := polEdit(t, "tests:\n", "tests:\n  - {subject: seniors, device: core-01, command: \"\u0441\u043e\u0440\u0443 z\u00fcrich\", expect: deny}\n")
	if _, out := polTest(t, body, polInv); !strings.Contains(out, "test 1, command, word 1") {
		t.Errorf("a test command of look-alikes: %s", polASCII(out))
	}
	if code, out := polTest(t, polEdit(t, polDeny, "deny: [\"description Z\u00fcrich\", \"/^Z\u00fcrich.*$/ **\", \"description \u6771\u4eacDC1\", \"description \u041c\u043e\u0441\u043a\u0432\u0430\"]"), polInv); code != 0 {
		t.Errorf("honest text in a rule fails:\n%s", polASCII(out))
	}
}

// A name is spelled as the inventory and the directory spell it. A name that cannot be told from an ASCII one is a line that does
// not fail.
func TestPolicyTestPassesHonestSitesAndGroups(t *testing.T) {
	for name, v := range map[string]string{
		"Istanbul district": "Sar\u0131yer", "Istanbul quarter": "Topkap\u0131", "en dash": "Berlin \u2013 DC1", "Hebrew with a mark": "\u05ea\u05dc \u05d0\u05d1\u05d9\u05d1\u200f",
		"Hindi": "\u0915\u094d\u200d\u0937", "Japanese": "\u6771\u4eacDC1", "Russian": "\u041c\u043e\u0441\u0442-1", "Persian": "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",
	} {
		if code, out := polTest(t, strings.ReplaceAll(polBase, "match: {site: core}", `match: {site: "`+v+`"}`), strings.ReplaceAll(polInv, "site: core", `site: "`+v+`"`)); code != 0 {
			t.Errorf("site, %s, as the inventory has it: exit %d\n%s", name, code, polASCII(out))
		}
	}
	for name, v := range map[string]string{"Russian exchange": "\u0410\u0422\u0421-5", "Russian town": "\u0421\u0443\u0440\u0430", "Greek island": "\u03a7\u0399\u039f", "full-width": "\uff34\uff2f\uff2b\uff39\uff2f"} {
		code, out := polTest(t, strings.ReplaceAll(polBase, "match: {site: core}", `match: {site: "`+v+`"}`), strings.ReplaceAll(polInv, "site: core", `site: "`+v+`"`))
		if code != 0 || !strings.Contains(out, "notice: characters: line ") || strings.Contains(out, "\ncharacters: ") {
			t.Errorf("site, %s: exit %d, and a note that does not fail is wanted\n%s", name, code, polASCII(out))
		}
	}
	for name, g := range map[string]string{"Turkish": "CN=A\u011f Yap\u0131,DC=example,DC=com", "en dash": "CN=Network \u2013 Admins,DC=example,DC=com",
		"Russian": "CN=\u0410\u0434\u043c\u0438\u043d\u0438\u0441\u0442\u0440\u0430\u0442\u043e\u0440\u044b,DC=example,DC=com"} {
		if code, _ := polTest(t, polEdit(t, polJuniors, `{name: juniors, group: "`+g+`",`), polInv); code != 0 {
			t.Errorf("group, %s: exit %d", name, code)
		}
	}
	if code, _ := polTest(t, polEdit(t, polJuniors, `{name: juniors, group: "CN=\u041c\u0422\u0421,DC=example",`), polInv); code != 0 {
		t.Error("a group of look-alikes fails")
	}
	// A look-alike inside a word of ASCII letters still fails, and so do two roles that read the same.
	if code, _ := polTest(t, polEdit(t, polJuniors, `{name: juniors, group: "CN=net\u043eps,DC=example",`), polInv); code == 0 {
		t.Error("netоps passes")
	}
	if code, _ := polTest(t, polEdit(t, polNoConfig, "  - {name: read\u2013only, deny: [\"telnet **\"]}\n  - {name: read-only, deny: [\"telnet **\"]}\n"+polNoConfig), polInv); code == 0 {
		t.Error("read-only and read<en dash>only pass side by side")
	}
}

// A name is never printed as a look-alike, and not as the redaction reads it.
func TestCharacterMessagesNeverPrintANameThatHoldsTheLetter(t *testing.T) {
	for _, body := range []string{strings.ReplaceAll(polBase, "core_guard", "c\u043ere_guard"), polEdit(t, "{name: core_guard, match: {site: core}", "{name: core_guard, match: {\"s\u0456te\": core}")} {
		_, out := polTest(t, body, polInv)
		var says []string
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "characters:") {
				says = append(says, l)
			}
		}
		if len(says) == 0 || strings.Contains(strings.Join(says, ""), "redacted") || strings.ContainsAny(strings.Join(says, ""), "\u043e\u0456") {
			t.Errorf("garbled or raw: %s", polASCII(strings.Join(says, "\n")))
		}
	}
}

// A rule that holds the letter as an escape is on its own line, not on the line of a later comment that holds it raw.
func TestCharacterMessagesNameTheLineOfAnEscape(t *testing.T) {
	_, out := polTest(t, polEdit(t, polDeny, `deny: ["c\u043enfigure **"]`, "tests:\n", "# \u0442\u043e\u043b\u044c\u043a\u043e\ntests:\n"), polInv)
	if !strings.Contains(out, "characters: line 13:") {
		t.Errorf("the rule is on line 13: %s", polASCII(out[strings.Index(out, "characters:"):][:60]))
	}
}

// The words do not say what is not true.
func TestCharacterMessagesSayWhatIsTrue(t *testing.T) {
	_, out := polTest(t, polEdit(t, polDeny, `deny: ["/^(reload|reb\u043e\u043et)$/ **"]`), polInv)
	if strings.Contains(out, "the rule never matches") || !strings.Contains(out, "this word never matches") {
		t.Errorf("a regex with one wrong word: %s", polASCII(out))
	}
	_, out = polTest(t, polEdit(t, "grants:\n", "grants: # reviewed \u0085  - {subject: juniors, scope: core, roles: [admin]}\n"), polInv)
	if strings.Contains(out, "reads as a comment") || !strings.Contains(out, "Many editors show one line here, and port49 reads two.") {
		t.Errorf("a hidden line break: %s", polASCII(out))
	}
}

// Every platform: on IOS XR, SR Linux and SR OS a deny also stops an abbreviation, so taking it away expands access.
func TestPolicyDiffCountsADenyThatStopsAnAbbreviation(t *testing.T) {
	for _, plat := range []string{"cisco_iosxr", "nokia_srlinux", "nokia_sros"} {
		inv := polFile(t, "inv.yaml", "devices:\n  - {name: core-01, platform: "+plat+", addresses: [10.0.0.1], attributes: {site: core}}\n")
		old := polEdit(t, polDeny, "deny: [\"telnet **\", \"configur\u0435 **\"]")
		code, out := polRun(t, "policy", "diff", "--old", polFile(t, "old.yaml", old), "--new", polFile(t, "new.yaml", polEdit(t, polDeny, `deny: ["telnet **"]`)), "--inventory", inv)
		if code == 0 || !strings.Contains(out, "EXPANDS") {
			t.Errorf("%s: exit %d\n%s", plat, code, polASCII(out))
		}
	}
}

// What text copied from a PDF, a chat or a Japanese keyboard holds, in a rule.
func TestPolicyTestFailsTheLettersThatHappenByAccident(t *testing.T) {
	for name, w := range map[string]string{
		"ligature fi": "con\ufb01gure", "ligature fl": "\ufb02ash", "ligature ffi": "tra\ufb03c", "curly quote": "description \u201chi\u201d",
		"single curly quote": "description it\u2019s", "asterisk operator": "reload \u2217\u2217", "Turkish capital I": "\u0130nterface",
		"i with a combining dot": "conf\u0069\u0307gure", "long vowel": "running\u30fcconfig", "half-width long vowel": "running\uff70config",
	} {
		if _, out := polTest(t, polEdit(t, polDeny, `deny: ["`+w+`"]`), polInv); !strings.Contains(out, "\ncharacters: ") {
			t.Errorf("%s: not found", name)
		}
	}
	if code, out := polTest(t, polEdit(t, polDeny, "deny: [\"description \u30b3\u30fc\u30d2\u30fc\"]"), polInv); code != 0 {
		t.Errorf("a Japanese word with the long vowel fails:\n%s", polASCII(out))
	}
}

// A regex deny typed right again is the repair, whatever the letter was.
func TestPolicyDiffPassesTheRepairOfEveryKindOfLetter(t *testing.T) {
	for name, w := range map[string]string{"dotless i": "conf\u0131gure", "ligature": "con\ufb01gure", "combining dot": "conf\u0069\u0307gure", "Turkish I": "\u0130nterface", "script g": "confi\u0261ure"} {
		right := strings.NewReplacer("\u0131", "i", "\ufb01", "fi", "\u0069\u0307", "i", "\u0130", "I", "\u0261", "g").Replace(w)
		if code, out := polDiff(t, polEdit(t, polDeny, `deny: ["/^(reload|`+w+`)$/ **"]`), polEdit(t, polDeny, `deny: ["/^(reload|`+right+`)$/ **"]`)); code != 0 {
			t.Errorf("%s: exit %d\n%s", name, code, polASCII(out))
		}
	}
}

// A name with Latin letters beside the letters of its own alphabet is spelled as the inventory has it: a notice, and it passes.
func TestPolicyTestPassesANameOfTwoAlphabetsWithANotice(t *testing.T) {
	for name, v := range map[string]string{"Moscow DC1": "\u041c\u043e\u0441\u043a\u0432\u0430DC1", "Kyiv DC2": "\u041a\u0438\u0457\u0432DC2",
		"Athens DC1": "\u0391\u03b8\u03ae\u03bd\u03b1DC1", "SQL server": "SQL\u0441\u0435\u0440\u0432\u0435\u0440", "a Latin c in Moscow": "\u041c\u043ec\u043a\u0432\u0430"} {
		code, out := polTest(t, strings.ReplaceAll(polBase, "match: {site: core}", `match: {site: "`+v+`"}`), strings.ReplaceAll(polInv, "site: core", `site: "`+v+`"`))
		if code != 0 || !strings.Contains(out, "notice: characters: ") {
			t.Errorf("%s: exit %d, and a notice is wanted\n%s", name, code, polASCII(out))
		}
	}
	if code, _ := polTest(t, polEdit(t, polJuniors, `{name: juniors, group: "CN=net\u043eps,DC=example,DC=com",`), polInv); code == 0 {
		t.Error("net<U+043E>ps passes")
	}
}

// Neither the inventory nor the directory spells the name of a role, a scope or a subject, so a notice there says nothing true.
func TestPolicyTestSaysNothingAboutTheNameOfARole(t *testing.T) {
	code, out := polTest(t, strings.ReplaceAll(polBase, "no_config", "\u041c\u0422\u0421"), polInv)
	if code != 0 || strings.Contains(out, "notice: characters") {
		t.Errorf("exit %d\n%s", code, polASCII(out))
	}
}

// A policy file saved as UTF-16 with Windows line ends (PowerShell 5 writes one) reads as the loader reads it.
func TestPolicyTestReadsAUTF16File(t *testing.T) {
	b := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(strings.ReplaceAll(polBase, "\n", "\r\n"))) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	if code, out := polTest(t, string(b), polInv); code != 0 || strings.Contains(out, "characters:") {
		t.Errorf("exit %d\n%s", code, polASCII(out))
	}
	body := strings.ReplaceAll(polEdit(t, polDeny, "deny: [\"c\u043enfigure **\"]"), "\n", "\r\n")
	be := []byte{0xfe, 0xff}
	for _, u := range utf16.Encode([]rune(body)) {
		be = binary.BigEndian.AppendUint16(be, u)
	}
	_, out := polTest(t, string(be), polInv)
	if !strings.Contains(out, "characters: line 13:") || strings.Count(out, "\ncharacters: ") != 1 {
		t.Errorf("a big-endian file: one look-alike on line 13 is wanted\n%s", polASCII(out))
	}
}
