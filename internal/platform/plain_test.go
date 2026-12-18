package platform

import (
	"strings"
	"testing"
)

// Every config check a built-in set ships has a plain finding text, so a new
// set cannot ship a check whose finding prints the set's own wording, and
// each says what to do in words free of the spec's vocabulary.
func TestEveryShippedConfigCheckHasPlainSays(t *testing.T) {
	for _, version := range Sets() {
		set, _ := Set(version)
		for name, d := range set {
			for _, c := range d.ConfigChecks {
				s, ok := plainSays[c.Match]
				if !ok {
					t.Errorf("set %s %s: no plain text for %q", version, name, c.Match)
					continue
				}
				if got := PlainSays(c); got != s {
					t.Errorf("set %s %s: PlainSays %q, want %q", version, name, got, s)
				}
				for _, j := range specJargon {
					if strings.Contains(s, j) {
						t.Errorf("%q says %q", s, j)
					}
				}
				if !strings.Contains(s, ". ") {
					t.Errorf("%q: no remedy sentence", s)
				}
			}
		}
	}
}

// Adding a line that decides who may log in or run commands can cut the
// operator off, so its advice has them keep a session open and test both ways
// in (re-review N1). A line that does neither gets the bare advice. Every
// line a built-in set requires is in the table, so a new one is judged here.
func TestAddAdviceWarnsWhereTheLineDecidesAccess(t *testing.T) {
	lines := map[string]bool{
		"aaa authorization exec default group port49 local":                     true,
		"aaa authorization commands all default group port49 local":             true,
		"aaa authorization commands 1 default group port49 local":               true,
		"aaa authorization commands 7 default group port49 local":               true,
		"aaa authorization commands 15 default group port49 local":              true,
		"aaa authorization config-commands":                                     true,
		"aaa authorization commands default group port49 local":                 true,
		"aaa authorization config-commands default group port49 local":          true,
		"aaa authentication login default group port49 local":                   true,
		"set system tacplus-options strict-authorization":                       true,
		"set system authentication-order tacplus":                               true,
		"privilege exec level 7 clear counters":                                 false,
		"aaa accounting commands all default start-stop group port49":           false,
		"aaa accounting commands 1 default start-stop group port49":             false,
		"aaa accounting commands 7 default start-stop group port49":             false,
		"aaa accounting commands 15 default start-stop group port49":            false,
		"set system accounting destination tacplus server 192.0.2.1 timeout 5":  false,
		`set system login message "aaa authorization strict-authorization now"`: false,
	}
	for line, warns := range lines {
		says := AddSays(line)
		if !strings.HasPrefix(says, "Add the line") {
			t.Errorf("%s: %q", line, says)
		}
		for _, w := range []string{"Keep a session open", "through port49", "break-glass account", "before you close it"} {
			if strings.Contains(says, w) != warns {
				t.Errorf("%s: %q: says %q is %v, want %v", line, says, w, !warns, warns)
			}
		}
	}
	for _, version := range Sets() {
		set, _ := Set(version)
		for name, d := range set {
			for _, line := range d.DeviceConfig {
				if _, ok := lines[line]; !ok {
					t.Errorf("set %s %s requires %q, which this test does not judge", version, name, line)
				}
			}
		}
	}
}

// check-config's output passes through RedactQuoted, which hides words inside
// backticks and quotes that look like a secret's. No message may lose a word
// to it: a command printed as `... --to «redacted»` is advice nobody can run.
func TestPlainMessagesSurviveTheOutputRedactor(t *testing.T) {
	messages := []string{templateDriftSays, notInheritedWhy}
	for _, s := range plainSays {
		messages = append(messages, s)
	}
	for _, version := range []string{"1.1.0", "1.3.0"} {
		set, _ := Set(version)
		for _, line := range []string{"set system services netconf ssh", "set system services rest http",
			"set system services xnm-ssl", "set system services xnm-clear-text", "set system services outbound-ssh client c",
			"set system services xnm-ssh", "set system services web-management http",
			"set system services extension-service request-response", "set system services service-deployment",
			"set system services SSH", "set system services ssh authorized-keys-command /bin/x",
			"set system login user web-management class p49-remote", "set apply-groups g", "netconf;",
			"set system services \"netconf"} {
			findings, err := CheckServices(set["juniper_junos"], []byte("set version 1\n"+line+"\n"))
			for _, f := range findings {
				messages = append(messages, f.Says)
			}
			if err != nil {
				messages = append(messages, err.Error())
			}
		}
	}
	for _, s := range messages {
		if got := RedactQuoted(AllRedactions(), s); got != s {
			t.Errorf("printed as\n%s\nwant\n%s", got, s)
		}
	}
}

// Advice that edits a login or authorization list first has the operator
// check their own way in, and says only what was measured (review I1, M1).
func TestPlainSaysAdviceKeepsTheOperatorsOwnAccess(t *testing.T) {
	for match, wants := range map[string][]string{
		`^aaa authentication enable default .*\b(local|enable)\s*$`: {"Before you take local or enable off the end of " +
			"the list, confirm that your break-glass account reaches privileged mode without `enable`, both over SSH " +
			"and on the console: with port49 down, expect `enable` not to work"},
		`^aaa authentication enable default\s+(?:group\s+\S+\s+)*(?:enable|line|local|none)\b`: {"Before you take that " +
			"method off the end of the list, confirm that your break-glass account reaches privileged mode without " +
			"`enable`, both over SSH and on the console", "End the list at `group port49`"},
		// The console finding says to set the password and never to take the console lines off first: that could cut
		// break-glass off the console.
		`^aaa authentication enable console .*\blocal\s*$`: {"Set the switch's own enable password now",
			"keep a session open while you do", "the capture left the line out"},
		`authentication-order .*\bpassword\b`: {"`delete system authentication-order` and then `set system " +
			"authentication-order tacplus`, in one commit", "has a password set", "If it is another list",
			"see what logs in through it", "take password out of it too", "you can ignore this finding for that line"},
		`^aaa authorization commands \d+ default .*\b(none|if-authenticated)\s*$`:       {"break-glass account"},
		`^aaa authorization commands \S+ default .*\b(none|if-authenticated)\s*$`:       {"break-glass account"},
		`^aaa authorization (config-)?commands default .*\b(none|if-authenticated)\s*$`: {"break-glass account"},
	} {
		for _, w := range wants {
			if !strings.Contains(plainSays[match], w) {
				t.Errorf("%s: %q lacks %q", match, plainSays[match], w)
			}
		}
	}
	for name, s := range map[string]string{"templateDriftSays": templateDriftSays, "notInheritedWhy": notInheritedWhy} {
		if !strings.Contains(s, "break-glass") {
			t.Errorf("%s removes group settings without a word on break-glass: %q", name, s)
		}
	}
}

// A `platforms:` block's check is the operator's own text and is printed as
// written, even where its match is a shipped one.
func TestPlainSaysKeepsABlocksOwnText(t *testing.T) {
	c := ConfigCheck{Match: `authentication-order .*\bpassword\b`, Says: "our own words"}
	if got := PlainSays(c); got != "our own words" {
		t.Errorf("PlainSays %q", got)
	}
}

// The template check's finding and the group refusal say what is wrong and
// what to do without the spec's vocabulary.
func TestTemplateMessagesArePlain(t *testing.T) {
	for _, s := range []string{templateDriftSays, notInheritedWhy} {
		for _, j := range specJargon {
			if strings.Contains(s, j) {
				t.Errorf("%q says %q", s, j)
			}
		}
	}
	for _, w := range []string{"in a way port49's reference doesn't", "everyone on that template", "Keep a session open",
		"load `port49 platform export --classes`"} {
		if !strings.Contains(templateDriftSays, w) {
			t.Errorf("templateDriftSays lacks %q", w)
		}
	}
}
