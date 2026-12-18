package platform

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
)

// sentinel is a value made at run time that stands for a password hash: no literal in the source can be mistaken for
// one, and a test can search every output for it.
func sentinel(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

const eosConsoleMatch = `^aaa authentication enable console .*\blocal\s*$`
const eosPasswordLine = `^enable\s+(password|secret)\b`

func unlessDialect() Dialect {
	return Dialect{ConfigChecks: []ConfigCheck{{Match: eosConsoleMatch, UnlessPresent: eosPasswordLine, Says: "says"}}}
}

// A check with unless_present is a finding only when no line of the configuration matches it, in whichever order the
// lines come.
func TestUnlessPresentFindsAnAbsence(t *testing.T) {
	h := sentinel(t)
	const console = "aaa authentication enable console local\n"
	cases := []struct {
		name, cfg string
		want      int
	}{
		{"no password line", "hostname x\n" + console, 1},
		{"password sha512", "hostname x\nenable password sha512 " + h + "\n" + console, 0},
		{"password before the console line", "enable password sha512 " + h + "\n" + console, 0},
		{"password after the console line", console + "enable password sha512 " + h + "\n", 0},
		{"secret", console + "enable secret 9 " + h + "\n", 0},
		{"password with a level", console + "enable password level 5 sha512 " + h + "\n", 0},
		{"a cleartext spelling", console + "enable password 0 " + h + "\n", 0},
		// Only a top-level line is the password: an indented one is under another command, and a word that starts
		// with `enable` is not it.
		{"indented line", console + "  enable password sha512 " + h + "\n", 1},
		{"another enable line", console + "enabled password sha512 " + h + "\n", 1},
		{"a comment", console + "! enable password sha512 " + h + "\n", 1},
		{"two console lines", console + console, 2},
		{"no console line", "hostname x\n", 0},
	}
	for _, tc := range cases {
		_, got, err := unlessDialect().ReadConfig([]byte(tc.cfg))
		if err != nil || len(got) != tc.want {
			t.Fatalf("%s: %d findings (%v), want %d", tc.name, len(got), err, tc.want)
		}
		for _, f := range got {
			if !f.Absent {
				t.Fatalf("%s: a finding that stands on an absence is not marked Absent", tc.name)
			}
		}
	}
}

// A check with no unless_present is a finding where its line is, and never Absent.
func TestAPlainCheckIsNotAnAbsence(t *testing.T) {
	d := Dialect{ConfigChecks: []ConfigCheck{{Match: eosConsoleMatch, Says: "says"}}}
	_, got, err := d.ReadConfig([]byte("enable password sha512 x\naaa authentication enable console local\n"))
	if err != nil || len(got) != 1 || got[0].Absent {
		t.Fatalf("%v %+v", err, got)
	}
}

// No finding, and no error, quotes the password line or its value.
func TestUnlessPresentNeverQuotesThePasswordLine(t *testing.T) {
	h := sentinel(t)
	// The password is present and the check is silent; with the console line only, the finding quotes that line.
	_, got, err := unlessDialect().ReadConfig([]byte("enable password sha512 " + h + "\naaa authentication enable console local\n"))
	if err != nil || len(got) != 0 {
		t.Fatalf("%v %+v", err, got)
	}
	// A configuration that cannot be read to the end is an error that quotes nothing of it.
	long := "aaa authentication enable console local\nenable password sha512 " + h + " " + strings.Repeat("x", 2<<20) + "\n"
	_, _, err = unlessDialect().ReadConfig([]byte(long))
	if err == nil || strings.Contains(err.Error(), h) {
		t.Fatalf("an unreadable configuration's error: %v", err)
	}
	for _, line := range []string{"aaa authentication enable console local", "hostname " + h} {
		_, fs, _ := unlessDialect().ReadConfig([]byte(line + "\n"))
		for _, f := range fs {
			if strings.Contains(f.Says, h) {
				t.Fatalf("says holds the sentinel: %q", f.Says)
			}
		}
	}
}

func TestUnlessPresentIsValidated(t *testing.T) {
	d, _ := Generic("1.3.0")
	d.ConfigChecks = []ConfigCheck{{Match: `^x`, UnlessPresent: `(`, Says: "says"}}
	if err := Validate("x", d); err == nil || !strings.Contains(err.Error(), "unless_present") {
		t.Fatalf("a pattern that does not compile: %v", err)
	}
	d.ConfigChecks = []ConfigCheck{{Match: `^x`, UnlessPresent: `^y`, Says: "says"}}
	if err := Validate("x", d); err != nil {
		t.Fatalf("a good pattern: %v", err)
	}
	d.ConfigChecks = []ConfigCheck{{Match: `^x`, UnlessPresent: Redacted, Says: "says"}}
	if err := Validate("x", d); err == nil {
		t.Fatal("a redacted unless_present was accepted: it was pasted back from a printed block")
	}
}

// A block's unless_present may hold anything, so it prints redacted unless a set ships it; a set's prints as written.
func TestRedactConfigCheckKeepsUnlessPresentRedacted(t *testing.T) {
	h := sentinel(t)
	block := ConfigCheck{Match: `^x`, UnlessPresent: "^enable password sha512 " + h, Says: "says"}
	out := RedactConfigCheck(AllRedactions(), block)
	if strings.Contains(out.UnlessPresent, h) {
		t.Fatalf("unless_present printed as %q", out.UnlessPresent)
	}
	set, _ := Set("1.4.0")
	for _, c := range set["arista_eos"].ConfigChecks {
		if c.UnlessPresent != "" && RedactConfigCheck(AllRedactions(), c) != c {
			t.Fatalf("a shipped check printed changed: %+v", RedactConfigCheck(AllRedactions(), c))
		}
	}
}

// Set 1.4.0: the enable list's method words, and the console enable list with no enable password.
func TestSet140EnableChecks(t *testing.T) {
	set, ok := Set("1.4.0")
	if !ok {
		t.Fatal("no set 1.4.0")
	}
	for _, name := range []string{"arista_eos", "cisco_iosxe"} {
		d := set[name]
		found := func(line string) bool {
			_, fs, err := d.ReadConfig([]byte(line + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range fs {
				if d.ConfigChecks[f.Check].UnlessPresent == "" {
					return true
				}
			}
			return false
		}
		for _, bad := range []string{
			"aaa authentication enable default group port49 local",
			"aaa authentication enable default group port49 enable",
			"aaa authentication enable default group port49 none",
			"aaa authentication enable default group port49 enable none",
			"aaa authentication enable default group port49 line",
			"aaa authentication enable default enable",
			"aaa authentication enable default local",
			"aaa authentication enable default group port49 group other local",
		} {
			if !found(bad) {
				t.Errorf("%s: %q is not found", name, bad)
			}
		}
		for _, good := range []string{
			"aaa authentication enable default group port49",
			"aaa authentication enable default group port49 group other",
			"aaa authentication enable default group tacacs+",
			"aaa authentication login default group port49 local",
		} {
			if found(good) {
				t.Errorf("%s: %q is found", name, good)
			}
		}
	}
	// 1.3.0's own check is untouched: a released set is never edited.
	old, _ := Set("1.3.0")
	for _, name := range []string{"arista_eos", "cisco_iosxe"} {
		for _, c := range old[name].ConfigChecks {
			if strings.Contains(c.Match, "enable default") && c.Match != `^aaa authentication enable default .*\b(local|enable)\s*$` {
				t.Errorf("set 1.3.0 %s was edited: %q", name, c.Match)
			}
		}
	}
	// Only EOS carries the console check.
	eos := set["arista_eos"]
	cfg := "hostname x\naaa authentication enable console local\n"
	_, fs, err := eos.ReadConfig([]byte(cfg))
	if err != nil || len(fs) != 1 || !fs[0].Absent {
		t.Fatalf("console list with no password: %v %+v", err, fs)
	}
	says := PlainSays(eos.ConfigChecks[fs[0].Check])
	for _, want := range []string{"without being asked for a password", "enable password", "keep a session open"} {
		if !strings.Contains(says, want) {
			t.Errorf("the finding lacks %q: %q", want, says)
		}
	}
	// It never tells anyone to remove the console lines first: that could lock break-glass out.
	for _, bad := range []string{"remove the console", "take the console", "delete the console", "no aaa authentication enable console"} {
		if strings.Contains(strings.ToLower(says), bad) {
			t.Errorf("the finding advises %q: %q", bad, says)
		}
	}
	_, fs, err = eos.ReadConfig([]byte(cfg + "enable password sha512 " + sentinel(t) + "\n"))
	if err != nil || len(fs) != 0 {
		t.Fatalf("console list with a password: %v %+v", err, fs)
	}
	for _, name := range []string{"cisco_iosxe", "cisco_nxos", "juniper_junos"} {
		_, fs, _ := set[name].ReadConfig([]byte(cfg))
		if len(fs) != 0 {
			t.Errorf("%s reports the EOS console line", name)
		}
	}
}

// IOS XE with no enable secret. With no enable list, `enable` on the console asks for nothing and gives full control
// (L97), so the finding says the console is open. With a list, `enable` is refused instead, so the finding is milder
// and must not say the console is open. A secret or a password silences both.
func TestSet140FindsAnIOSXERouterWithNoEnableSecret(t *testing.T) {
	set, _ := Set("1.4.0")
	xe := set["cisco_iosxe"]
	h := sentinel(t)
	const aaa, list = "hostname x\naaa new-model\n", "aaa authentication enable default group port49\n"
	for _, tc := range []struct {
		name, cfg, want string // want is the line the finding is on, "" for none
	}{
		{"no list, no secret", aaa, "aaa new-model"},
		{"a list, no secret", aaa + list, "aaa authentication enable default group port49"},
		{"no list, a secret", aaa + "enable secret 9 " + h + "\n", ""},
		{"a list, a secret before it", "enable secret 9 " + h + "\n" + aaa + list, ""},
		{"a list, a secret after it", aaa + list + "enable secret 9 " + h + "\n", ""},
		{"a password", aaa + "enable password 7 " + h + "\n", ""},
		{"a cleartext password", aaa + "enable password " + h + "\n", ""},
		{"a cleartext password that starts like level", aaa + "enable password levelled" + h + "\n", ""},
		{"a secret for level 15 by name", aaa + "enable secret level 15 9 " + h + "\n", ""},
		{"a capture with the value masked", aaa + "enable secret 9 <removed>\n", ""},
		// A secret for another level does not answer `enable`, which asks for level 15.
		{"a secret for level 5 only", aaa + "enable secret level 5 9 " + h + "\n", "aaa new-model"},
		{"a local account's secret", aaa + "username a privilege 15 secret 9 " + h + "\n", "aaa new-model"},
		{"a comment", aaa + "! enable secret 9 " + h + "\n", "aaa new-model"},
		{"no aaa new-model", "hostname x\n", ""},
	} {
		_, fs, err := xe.ReadConfig([]byte(tc.cfg))
		if err != nil {
			t.Fatal(err)
		}
		if tc.want == "" {
			if len(fs) != 0 {
				t.Errorf("%s: %+v", tc.name, fs)
			}
			continue
		}
		if len(fs) != 1 || fs[0].Text != tc.want || !fs[0].Absent {
			t.Errorf("%s: want one finding on %q: %+v", tc.name, tc.want, fs)
			continue
		}
		says := PlainSays(xe.ConfigChecks[fs[0].Check])
		for _, w := range []string{"no enable secret", "Set an enable secret", "keep it with your break-glass credentials",
			"keep a session open"} {
			if !strings.Contains(says, w) {
				t.Errorf("%s: %q lacks %q", tc.name, says, w)
			}
		}
		open := strings.Contains(says, "Anyone who can log in on the console can type `enable` and get full control without a password")
		if open != (tc.want == "aaa new-model") {
			t.Errorf("%s: says the console is open now = %v: %q", tc.name, open, says)
		}
		if tc.want != "aaa new-model" && !strings.Contains(says, "refuses `enable`") {
			t.Errorf("%s: %q does not say that `enable` is refused", tc.name, says)
		}
	}
	// The other platforms, and the released sets, do not report it.
	for _, name := range []string{"arista_eos", "cisco_nxos"} {
		if _, fs, _ := set[name].ReadConfig([]byte(aaa + list)); len(fs) != 0 {
			t.Errorf("%s: %+v", name, fs)
		}
	}
	old, _ := Set("1.3.0")
	if _, fs, _ := old["cisco_iosxe"].ReadConfig([]byte(aaa + list)); len(fs) != 0 {
		t.Errorf("set 1.3.0 was edited: %+v", fs)
	}
}

// Set 1.4.0's enable list check reports every list 1.3.0's did (a method that is not port49's at the end), and also a
// `local`, `enable`, `line` or `none` anywhere in the list, whatever words come before or after it. A list of port49
// groups alone is not reported.
func TestEnableDefaultCheckReportsEverythingTheOldOneDidAndMore(t *testing.T) {
	old, _ := Set("1.3.0")
	cur, _ := Set(DefaultSet)
	match := func(set map[string]Dialect, name, line string) bool {
		for _, c := range set[name].ConfigChecks {
			// A check that needs another line absent is not the enable list check.
			if strings.Contains(c.Match, "authentication enable default") && c.UnlessPresent == "" {
				if re := regexp.MustCompile(c.Match); re.MatchString(line) {
					return true
				}
			}
		}
		return false
	}
	reported := []string{
		"aaa authentication enable default local",
		"aaa authentication enable default enable",
		"aaa authentication enable default group port49 local",
		"aaa authentication enable default group port49 enable",
		"aaa authentication enable default group port49 line",
		"aaa authentication enable default group port49 none",
		"aaa authentication enable default none",
		"aaa authentication enable default line",
		"aaa authentication enable default local group port49",
		"aaa authentication enable default tacacs+ enable",
		"aaa authentication enable default cache g1 enable",
		"aaa authentication enable default group port49 cache g1 enable",
		"aaa authentication enable default radius none",
		"aaa authentication enable default group port49 local none",
		"aaa authentication enable default group port49 local\r",
		"aaa authentication enable default group local",
	}
	for _, name := range []string{"arista_eos", "cisco_iosxe"} {
		for _, l := range reported {
			if !match(cur, name, l) {
				t.Errorf("%s: 1.4.0 does not report %q", name, l)
			}
		}
		// Whatever 1.3.0 reported 1.4.0 reports.
		for _, l := range reported {
			if match(old, name, l) && !match(cur, name, l) {
				t.Errorf("%s: 1.3.0 reported %q and 1.4.0 does not", name, l)
			}
		}
		for _, l := range []string{
			"aaa authentication enable default group port49",
			"aaa authentication enable default group port49 group port49b",
			"aaa authentication enable default group port49-none",
			"aaa authentication enable default group enable-servers",
			"aaa authentication login default group port49 local",
		} {
			if match(cur, name, l) {
				t.Errorf("%s: 1.4.0 reports %q", name, l)
			}
		}
	}
}

// The login lists: `none` in any list is a finding on IOS XE, whatever the list is named; EOS names two.
func TestLoginNoneCheckReadsAnyListNameOnIOSXE(t *testing.T) {
	cur, _ := Set(DefaultSet)
	find := func(name, line string) bool {
		_, fs, err := cur[name].ReadConfig([]byte("hostname x\n" + line + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		return len(fs) > 0
	}
	for _, l := range []string{"aaa authentication login CONSOLE none", "aaa authentication login mylist local none",
		"aaa authentication login default group port49 none", "aaa authentication login VTY none"} {
		if !find("cisco_iosxe", l) {
			t.Errorf("iosxe: %q is not reported", l)
		}
	}
	for _, l := range []string{"aaa authentication login CONSOLE local", "aaa authentication login default group port49 local"} {
		if find("cisco_iosxe", l) {
			t.Errorf("iosxe: %q is reported", l)
		}
	}
	if !find("arista_eos", "aaa authentication login console none") || find("arista_eos", "aaa authentication login console local") {
		t.Error("eos login console")
	}
}
