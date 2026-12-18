package platform

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// LocalAccount is a device-local account a configuration declares, and the
// line that declares it.
type LocalAccount struct {
	Name string
	Line int
}

// ConfigFinding is a configuration line one of the adapter's checks names:
// Check is the check's index in the adapter's ConfigChecks.
type ConfigFinding struct {
	Line  int
	Text  string
	Says  string
	Check int
	// Absent is set where the check's finding stands on a line the
	// configuration lacks (UnlessPresent): a capture that left that line out,
	// `| section aaa` for one, would report a problem that is not there, so
	// the caller says so instead of failing the device.
	Absent bool
}

// ReadConfig reads a device's configuration text, as `show running-config`
// prints it, against the adapter: every local account its LocalAccounts
// patterns name, every line a ConfigChecks entry matches, and an error where
// the text could not be read to the end. It is a lab and CI instrument: port49
// never logs into a device (spec §8, "Verification").
func (d Dialect) ReadConfig(config []byte) ([]LocalAccount, []ConfigFinding, error) {
	var accounts []LocalAccount
	var findings []ConfigFinding
	var accountRes, checkRes []*regexp.Regexp
	// Validate compiled every pattern; one that does not compile here is
	// skipped rather than trusted to panic.
	for _, p := range d.LocalAccounts {
		if re, err := regexp.Compile(p); err == nil && re.NumSubexp() == 1 {
			accountRes = append(accountRes, re)
		}
	}
	checks := make(map[*regexp.Regexp]int)
	// unless[i] is the pattern of check i's UnlessPresent, and seen[i] whether
	// any line matched it. Only the fact is kept: the line may be a password's.
	unless := map[int]*regexp.Regexp{}
	seen := map[int]bool{}
	for i, c := range d.ConfigChecks {
		if re, err := regexp.Compile(c.Match); err == nil {
			checkRes, checks[re] = append(checkRes, re), i
			if c.UnlessPresent != "" {
				if ure, err := regexp.Compile(c.UnlessPresent); err == nil {
					unless[i] = ure
				}
			}
		}
	}
	err := eachLine(config, func(n int, line string) {
		for _, re := range accountRes {
			if m := re.FindStringSubmatch(line); m != nil {
				accounts = append(accounts, LocalAccount{Name: m[1], Line: n})
			}
		}
		for i, ure := range unless {
			if !seen[i] && ure.MatchString(line) {
				seen[i] = true
			}
		}
		for _, re := range checkRes {
			if re.MatchString(line) {
				i := checks[re]
				findings = append(findings, ConfigFinding{Line: n, Text: line, Says: d.ConfigChecks[i].Says, Check: i,
					Absent: unless[i] != nil})
			}
		}
	})
	if err != nil {
		return nil, nil, err
	}
	// A finding that stands on an absence stands only if the line never came.
	findings = slices.DeleteFunc(findings, func(f ConfigFinding) bool { return f.Absent && seen[f.Check] })
	return accounts, findings, nil
}

// Missing is every line of required, an adapter's DeviceConfig, that the
// configuration does not carry as a top-level line of its own, with runs of
// whitespace read as one space: a line the adapter's renderings depend on is
// checked by its presence, which no ConfigChecks entry can do (IOS-XE's
// level-7 command method list, spec §6). A line indented under another
// command, or carrying more words, is not the line. It is an error where the
// text could not be read to the end.
func Missing(config []byte, required []string) ([]string, error) {
	carried := map[string]bool{}
	err := eachLine(config, func(_ int, line string) {
		if line != "" && !unicode.IsSpace(rune(line[0])) {
			carried[strings.Join(strings.Fields(line), " ")] = true
		}
	})
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, line := range required {
		if !carried[strings.Join(strings.Fields(line), " ")] {
			missing = append(missing, line)
		}
	}
	return missing, nil
}

// eachLine calls fn with each line of config and its number, from 1. A read
// that stopped short is not a clean configuration: whatever followed the line
// it stopped at was never checked, so it is an error, and it quotes nothing
// from the text.
func eachLine(config []byte, fn func(n int, line string)) error {
	sc := bufio.NewScanner(bytes.NewReader(config))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for n := 1; sc.Scan(); n++ {
		fn(n, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("check-config could not read the configuration to the end (%w), so everything after that "+
			"point went unchecked. Check that the file is a plain-text configuration capture", err)
	}
	return nil
}

// ConfigFloor is d, the adapter a policy gives a platform, with the set's
// adapter ref laid under what the configuration check reads: ref's
// device_config lines, local_accounts patterns and config_checks come first,
// and d's own follow where ref lacks them. A `platforms:` block adds to what
// the check holds a device to and never takes from it, `replace: true`
// included, since the device behind the name is the same device: a block
// that rewrites a set line ending in `local` to end in `none` still has the
// set's line required, and its own flagged by the set's checks.
func ConfigFloor(d, ref Dialect) Dialect {
	d = d.clone()
	d.DeviceConfig = union(ref.DeviceConfig, d.DeviceConfig)
	d.LocalAccounts = union(ref.LocalAccounts, d.LocalAccounts)
	d.ConfigChecks = union(ref.ConfigChecks, d.ConfigChecks)
	return d
}

// union is base, then every element of more base lacks, in a new slice; nil
// where both are empty.
func union[T comparable](base, more []T) []T {
	var out []T
	for _, list := range [][]T{base, more} {
		for _, e := range list {
			if !slices.Contains(out, e) {
				out = append(out, e)
			}
		}
	}
	return out
}

// RedactConfigLine is a configuration line as port49 may print it: its runs of
// whitespace one space, and every word rules hide «redacted», since a device
// configuration and a block's device_config are full of secrets (spec §5.8).
// A line some built-in set's adapter ships as device_config is printed as
// written: it is lab text, never a secret, and the abbreviation matching that
// reads `authentication` as `authentication-key` would otherwise hide which
// line a device lacks.
func RedactConfigLine(rules []Redaction, line string) string {
	line = strings.Join(strings.Fields(line), " ")
	for _, set := range sets {
		for _, d := range set {
			if slices.Contains(d.DeviceConfig, line) {
				return line
			}
		}
	}
	return RedactProse(rules, line)
}

// EchoConfigLine is RedactConfigLine for the line of a shipped method-list check, with the method words showing, so
// the operator can find the line: `aaa authentication enable|login default|console ...` shows only the words group,
// local, enable, line, none, tacacs+ and radius, and, straight after group, port49, tacacs+ and radius. Every other word, including any
// other group name and a word that only begins like one of these, stays redacted. Words are compared whole.
func EchoConfigLine(rules []Redaction, line string) string {
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "aaa" || f[1] != "authentication" || (f[2] != "enable" && f[2] != "login") {
		return RedactConfigLine(rules, line)
	}
	name := f[3]
	switch {
	case name == "default" || name == "console":
	case f[2] == "login" && name == "CONSOLE":
		// IOS XE names its console list CONSOLE, the reference's own.
	case f[2] == "login":
		name = Redacted // any other list name is the operator's and stays redacted; the methods still show
	default:
		return RedactConfigLine(rules, line)
	}
	out := append(f[:3:3], name)
	prev := ""
	for _, w := range f[4:] {
		show := false
		switch {
		case prev == "group":
			show = w == "port49" || w == "tacacs+" || w == "radius"
		default:
			show = slices.Contains([]string{"group", "local", "enable", "line", "none", "tacacs+", "radius"}, w)
		}
		if show {
			out = append(out, w)
		} else {
			out = append(out, Redacted)
		}
		prev = w
	}
	return strings.Join(out, " ")
}

// ShippedConfigCheck reports whether some built-in set's adapter ships c, as
// written: its match reads a method list or an authentication order, lines
// that carry no secret, and its says is lab text. Any other check is a
// `platforms:` block's, which may match any line and say anything.
func ShippedConfigCheck(c ConfigCheck) bool {
	for _, set := range sets {
		for _, d := range set {
			if slices.Contains(d.ConfigChecks, c) {
				return true
			}
		}
	}
	return false
}

// plainSays is what `port49 devices check-config` and `port49 platform show`
// print for each config check a built-in set ships, by its match: what is
// wrong, why it matters and what to do, in the operator's words (Ryan,
// 2026-12-18). A released set is never edited (spec §8), so its file keeps
// the `says` it shipped with, which `platform export` writes. Every shipped
// match has an entry (TestEveryShippedConfigCheckHasPlainSays).
var plainSays = map[string]string{
	`^aaa authorization commands \d+ default .*\b(none|if-authenticated)\s*$`: "the command authorization list ends " +
		"in none or if-authenticated, so when port49 answers with an error or can't be reached, the device allows " +
		"every command at that level. End the list in local, after checking that your break-glass account is a local " +
		"account that may run the commands you need (tests/lab/results/L4-error-cisco_iosxe.md)",
	`^aaa authorization commands \S+ default .*\b(none|if-authenticated)\s*$`: "the command authorization list ends " +
		"in none or if-authenticated, so when port49 can't answer, an operator session at level 15 can run every " +
		"command. End the list in local, after checking that your break-glass account is a local account that may " +
		"run the commands you need",
	`^aaa authorization (config-)?commands default .*\b(none|if-authenticated)\s*$`: "the command authorization list " +
		"ends in none or if-authenticated, so when port49 can't answer, an operator session can run every " +
		"command. End the list in local, after checking that your break-glass account is a local account that may " +
		"run the commands you need",
	`^aaa authentication enable default .*\b(local|enable)\s*$`: "the enable list falls back to a local enable " +
		"secret, so someone who reaches enable that way gets the level port49 granted their username without " +
		"port49 checking it. Before you take local or enable off the end of the list, confirm that your break-glass " +
		"account reaches privileged mode without `enable`, both over SSH and on the console: with port49 down, " +
		"expect `enable` not to work",
	// Set 1.4.0's checks. Each says what is wrong, why it matters and what to do, one sentence apiece.
	`^aaa authentication enable default\s+(?:.*\s)?(?:enable|line|local|local-case|none)(?:\s|$)`: "this enable list ends " +
		"in a method that does not ask port49 (local, enable, line or none). Someone who reaches enable that way " +
		"gets the level port49 granted them with no port49 check, and with none no password at all. End the list " +
		"at `group port49`, after confirming that your break-glass account reaches privileged mode over SSH " +
		"without `enable`",
	`^aaa authentication enable console\s+(?:.*\s)?none(?:\s|$)`: "the console's enable list contains none. " +
		"none always succeeds, so anyone who can log in on the console gets full access without a password. " +
		"Remove none from the list",
	`^aaa authentication enable console\s+(?:.*\s)?local(?:\s|$)`: "the console's enable list contains local and " +
		"no enable password is set. Anyone who can log in on the console gets full access without being asked " +
		"for a password. Set the switch's own enable password, keep it with your break-glass credentials, and " +
		"keep a session open while you do",
	`^aaa new-model\s*$`: "this router has no enable secret and no enable list. Anyone who can " +
		"log in on the console can type `enable` and get full control without a password. Set an enable secret now, " +
		"keep it with your break-glass credentials, and keep a session open while you do",
	`^aaa authentication enable default\s`: "this router has no enable secret. With port49's reference enable list it " +
		"refuses `enable` while port49d is stopped, so break-glass can't get full control that way and needs the " +
		"reference's console lines. If this line is ever removed, anyone who can log in on the console gets full " +
		"control without a password. Set an enable secret, keep it with your break-glass credentials, and keep a " +
		"session open while you do",
	`^aaa authentication login\s+\S+\s+(?:.*\s)?none(?:\s|$)`: "this login list contains none. none means no authentication, so anyone who can reach the login gets in without a password. Remove none from the list",
	`^aaa authentication login (?:console|default)\s+(?:.*\s)?none(?:\s|$)`: "this login list contains none. " +
		"none means no authentication, so anyone who can reach the login gets in without a password. Remove none " +
		"from the list",
	`authentication-order .*\bpassword\b`: "this line lists password in an authentication-order. If it is `system " +
		"authentication-order`, a user port49 denies can still log in with a local password. Check that your " +
		"break-glass account has a password set, then run `delete system authentication-order` and then `set " +
		"system authentication-order tacplus`, in one commit: `set` alone adds to the list and leaves password " +
		"there. If it is another list, those commands don't change it: see what logs in through it. If " +
		"people log in to the device through it, as with Telnet's own list, take password out of it too. If it only " +
		"serves something else, such as an access profile for VPN users, you can ignore this finding for that line, " +
		"and check-config will keep reporting it (tests/lab/results/L4-juniper_*.md)",
	`^set\s+system\s+login\s+class\s+p49-remote\s+permissions\b`: "the p49-remote login class has permissions. " +
		"Every port49 session lands in that class and gets them, which port49 never granted " +
		"(tests/lab/results/L12-juniper_*.md). Remove the permissions from p49-remote, and check with `show " +
		"configuration | display set`",
}

// AccessCare is how to make a change that decides who may log in or run
// commands without being cut off by it. A deny from port49 is final, so while
// it answers it may refuse a local account it does not know
// (tests/lab/results/L4-error-cisco_nxos.md): break-glass is tested with
// port49 out of reach.
const AccessCare = "Keep a session open while you do it, and before you close it test two new logins, running a " +
	"command you need in each: one through port49, and one with your break-glass account while the device can't " +
	"reach port49 (while port49 answers, it can refuse that account)"

// decidesAccess reports whether a device_config line, by its leading words,
// decides who may log in or which commands run: an AAA login or
// authorization list, or Junos's authentication order or
// strict-authorization. A value further along the line is not read.
func decidesAccess(line string) bool {
	f := strings.Fields(line)
	return len(f) >= 2 && f[0] == "aaa" && (f[1] == "authorization" || f[1] == "authentication") ||
		len(f) >= 3 && f[0] == "set" && f[1] == "system" && f[2] == "authentication-order" ||
		len(f) >= 4 && f[0] == "set" && f[1] == "system" && f[2] == "tacplus-options" && f[3] == "strict-authorization"
}

// AddSays is the remedy for a required line a device lacks, with AccessCare
// where adding it could cut the operator off.
func AddSays(line string) string {
	if decidesAccess(line) {
		return "Add the line. It decides who can log in or which commands they can run. " + AccessCare
	}
	return "Add the line"
}

// PlainSays is what check-config and `platform show` print as c's says: the
// plain text for a check a built-in set ships (ShippedConfigCheck), and a
// `platforms:` block's own says, as written, for any other.
func PlainSays(c ConfigCheck) string {
	if s, ok := plainSays[c.Match]; ok && ShippedConfigCheck(c) {
		return s
	}
	return c.Says
}

// ShippedConfigMatch reports whether some built-in set's adapter ships a
// config check whose match is match: lab text, never a secret, whatever a
// block's check says beside it.
func ShippedConfigMatch(match string) bool {
	for _, set := range sets {
		for _, d := range set {
			for _, c := range d.ConfigChecks {
				if c.Match == match {
					return true
				}
			}
		}
	}
	return false
}

// RedactConfigCheck is c as port49 may print it: as written where a set ships
// it (ShippedConfigCheck), and otherwise its says redacted as prose by rules,
// and its match too unless a set ships that match (ShippedConfigMatch), since
// a block's text may carry a secret (spec §5.8).
func RedactConfigCheck(rules []Redaction, c ConfigCheck) ConfigCheck {
	if ShippedConfigCheck(c) {
		return c
	}
	out := ConfigCheck{Match: c.Match, Says: RedactProse(rules, c.Says), UnlessPresent: c.UnlessPresent}
	if !ShippedConfigMatch(c.Match) {
		out.Match = RedactProse(rules, c.Match)
	}
	// A block's unless_present names a line that may be a password's.
	if c.UnlessPresent != "" && !shippedBy(func(d Dialect) bool {
		return slices.ContainsFunc(d.ConfigChecks, func(s ConfigCheck) bool { return s.UnlessPresent == c.UnlessPresent })
	}) {
		out.UnlessPresent = RedactProse(rules, c.UnlessPresent)
	}
	return out
}

// shippedBy reports whether some built-in set's adapter satisfies has: text a
// set ships is lab text, never a secret, and prints as written.
func shippedBy(has func(Dialect) bool) bool {
	for _, set := range sets {
		for _, d := range set {
			if has(d) {
				return true
			}
		}
	}
	return false
}

// ShippedText reports whether some built-in set's adapter ships text as one
// of the values a block can also write: a device_config line, a config
// check's match or says, an unreachable rule, a fallback text or an entity
// class pattern. Such text is lab text, never a secret, and prints as written
// wherever port49 quotes it.
func ShippedText(text string) bool {
	return shippedBy(func(d Dialect) bool {
		if slices.Contains(d.DeviceConfig, text) || slices.ContainsFunc(d.ConfigChecks, func(c ConfigCheck) bool {
			return c.Match == text || c.Says == text || c.UnlessPresent != "" && c.UnlessPresent == text
		}) {
			return true
		}
		for _, list := range d.Unreachable {
			if slices.Contains(list, text) {
				return true
			}
		}
		for _, t := range d.Fallback {
			if t == text {
				return true
			}
		}
		for _, list := range d.EntityClasses {
			if slices.Contains(list, text) {
				return true
			}
		}
		return false
	})
}

// RedactUnreachable is an unreachable rule as port49 may print it: as
// written where a set ships it, and otherwise redacted as a rule is
// (RedactRule), since a block's rule is policy text like a role's (spec §5.8).
func RedactUnreachable(rules []Redaction, rule string) string {
	if shippedBy(func(d Dialect) bool {
		for _, list := range d.Unreachable {
			if slices.Contains(list, rule) {
				return true
			}
		}
		return false
	}) {
		return rule
	}
	words, _ := RedactRule(rules, strings.Fields(rule))
	return strings.Join(words, " ")
}

// RedactFallback is a fallback text as port49 may print it: as written where
// a set ships it as measured, and otherwise redacted as prose (RedactProse):
// a block's text, or its note, is the operator's and may say anything.
func RedactFallback(rules []Redaction, text string) string {
	if shippedBy(func(d Dialect) bool {
		for _, t := range d.Fallback {
			if t == text {
				return true
			}
		}
		return false
	}) {
		return text
	}
	return RedactProse(rules, text)
}

// RedactClassPatterns is an entity class's patterns as port49 may print
// them. A class a rule names where a value is redacted holds those values,
// `snmp-server community @bad **` bad communities, and every pattern reads
// Redacted, as the blob event writes it; otherwise a pattern a set ships for
// the class prints as written, and any other is redacted as prose, since a
// block's regex may spell a secret out.
func RedactClassPatterns(rules []Redaction, class string, patterns []string, secret bool) []string {
	out := make([]string, len(patterns))
	for i, p := range patterns {
		switch {
		case secret:
			out[i] = Redacted
		case shippedBy(func(d Dialect) bool { return slices.Contains(d.EntityClasses[class], p) }):
			out[i] = p
		default:
			out[i] = RedactProse(rules, p)
		}
	}
	return out
}

// RedactAdapter is d with every text a `platforms:` block can write that may
// carry a secret as port49 may print it (spec §5.8): its device_config lines
// and config checks (RedactConfigLine, RedactConfigCheck), its
// unreachable rules, its fallback text and note, and its entity classes'
// patterns, secret naming the classes a rule names where a value is
// redacted. A set's own text prints as written.
func RedactAdapter(patterns []Redaction, secret map[string]bool, d Dialect) Dialect {
	if d.DeviceConfig != nil {
		lines := make([]string, len(d.DeviceConfig))
		for i, line := range d.DeviceConfig {
			lines[i] = RedactConfigLine(patterns, line)
		}
		d.DeviceConfig = lines
	}
	if d.ConfigChecks != nil {
		checks := make([]ConfigCheck, len(d.ConfigChecks))
		for i, c := range d.ConfigChecks {
			checks[i] = RedactConfigCheck(patterns, c)
		}
		d.ConfigChecks = checks
	}
	for _, lists := range []*map[string][]string{&d.Unreachable, &d.UnreachableNote} {
		if *lists == nil {
			continue
		}
		out := make(map[string][]string, len(*lists))
		for level, rules := range *lists {
			out[level] = make([]string, len(rules))
			for i, rule := range rules {
				out[level][i] = RedactUnreachable(patterns, rule)
			}
		}
		*lists = out
	}
	for _, texts := range []*map[string]string{&d.Fallback, &d.FallbackNote} {
		if *texts == nil {
			continue
		}
		out := make(map[string]string, len(*texts))
		for level, text := range *texts {
			out[level] = RedactFallback(patterns, text)
		}
		*texts = out
	}
	if d.EntityClasses != nil {
		classes := make(map[string][]string, len(d.EntityClasses))
		for class, list := range d.EntityClasses {
			classes[class] = RedactClassPatterns(patterns, class, list, secret[class])
		}
		d.EntityClasses = classes
	}
	return d
}
