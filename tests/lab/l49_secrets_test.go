//go:build lab

package lab

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
)

// The secrets a backup holds, by kind. A backup that Oxidized takes is stored, so whether it is itself secret depends
// on what the device writes into it and what Oxidized leaves out. The count is of statements, by a fixed list of kinds;
// a note or evidence holds the kind's name and two numbers, never a line, a user name, a community or a value.

// secretKinds is the fixed list, in the order a note names them.
var secretKinds = []string{
	"tacacs_radius_key", "local_password", "enable_or_root_password", "snmp_secret", "routing_protocol_key", "private_key_or_certificate",
}

// secretCount is, for one kind, the statements with a value (clear or encoded) and the statements whose value was masked
// by the device or by Oxidized, or is missing.
type secretCount struct{ WithValue, Masked int }

// secretRule recognises one statement of a kind. form says in words which statement it is, for the note: what is counted
// is what these forms say, and a 0 is a 0 of these forms only. re runs on the statement's text (the value, when there is
// one, is the group v); under, when not empty, names blocks of which one has to be above the statement (a Junos block
// header's first word, or an IOS XE `tacacs server NAME` line).
//
// A statement that can hold several secrets (an SNMPv3 user's two keys, a username's password and secret) has values: it
// lists the value tokens, and the statement counts as holding a value if any one of them is still there.
type secretRule struct {
	kind, form string
	re         *regexp.Regexp
	under      []string
	values     func(text string) []string
}

// words splits a line into its words, a `<...>` mark of Oxidized being one word.
var words = regexp.MustCompile(`<[^>]*>|\S+`)

// valueAfter lists the value that follows each of the keywords in a line: after the keyword, any word that only says how
// the value is encoded or which cipher it is for (skip) is passed over, and the next word is the value.
func valueAfter(text string, keywords, skip *regexp.Regexp) []string {
	w := words.FindAllString(text, -1)
	var out []string
	for i := 0; i < len(w); i++ {
		if !keywords.MatchString(w[i]) {
			continue
		}
		j := i + 1
		for j < len(w) && skip.MatchString(w[j]) {
			j++
		}
		if j < len(w) {
			out = append(out, w[j])
			i = j
		}
	}
	return out
}

var (
	userKeywords = regexp.MustCompile(`^(?:secret|password)$`)
	userSkip     = regexp.MustCompile(`^(?:\d|sha512|md5|sha256|scrypt)$`)
	snmpKeywords = regexp.MustCompile(`^(?:auth|priv)$`)
	// the algorithm (`md5`, `sha`) and, after priv, the cipher (`aes-128`, `aes 128`, `des`) come before the key
	snmpSkip = regexp.MustCompile(`^(?:md5|sha|sha-1|sha-2|sha-256|sha224|sha256|sha384|sha512|aes|aes-?\d*|3?des|\d+)$`)
)

// hostCommunity is the community of `snmp-server host`: the word after `version 1|2c`, or after `traps` or `informs` when
// there is no version. A version 3 line names a user, and a line with neither has no community.
func hostCommunity(text string) []string {
	w := words.FindAllString(text, -1)
	options := regexp.MustCompile(`^(?:version|udp-port|use-vrf|vrf|source-interface|traps|informs|inform|trap)$`)
	for i := 0; i+1 < len(w); i++ {
		switch {
		case w[i] == "version" && (w[i+1] == "1" || w[i+1] == "2c") && i+2 < len(w):
			return []string{w[i+2]}
		case (w[i] == "traps" || w[i] == "informs") && !options.MatchString(w[i+1]) && !(i+2 < len(w) && w[i+1] == "version"):
			return []string{w[i+1]}
		}
	}
	// without version 1|2c, traps or informs: the first word after the address (and after `vrf NAME`), unless it is an option
	if !slices.Contains(w, "version") && len(w) > 3 {
		i := 3
		if w[i] == "vrf" && len(w) > i+2 {
			i += 2
		}
		if i < len(w) && !options.MatchString(w[i]) {
			return []string{w[i]}
		}
	}
	return nil
}

func usernameValues(text string) []string { return valueAfter(text, userKeywords, userSkip) }
func snmpUserValues(text string) []string { return valueAfter(text, snmpKeywords, snmpSkip) }

const junosValue = `\s*(?P<v>[^;]*?);?\s*$`

var secretRules = []secretRule{
	// first match wins, so the root's password is told from a user's before the general rule
	{"enable_or_root_password", "Junos `root-authentication` password", regexp.MustCompile(`^(?:encrypted-password|plain-text-password-value)` + junosValue), []string{"root-authentication"}, nil},
	{"enable_or_root_password", "`enable secret` or `enable password`", regexp.MustCompile(`^enable\s+(?:secret|password)\s*(?P<v>.*)$`), nil, nil},
	{"tacacs_radius_key", "Junos `secret` in a `tacplus-server` or `radius-server` block, also `ADDRESS secret ...;` on one line", regexp.MustCompile(`^(?:\S+\s+)?secret` + junosValue), []string{"tacplus-server", "radius-server", "tacplus", "radius"}, nil},
	{"tacacs_radius_key", "`tacacs-server` and `radius-server` lines with `key`", regexp.MustCompile(`^(?:tacacs|radius)-server\b.*?\bkey\b\s*(?P<v>.*)$`), nil, nil},
	{"tacacs_radius_key", "`key` in a `tacacs server` or `radius server` block", regexp.MustCompile(`^key\b\s*(?P<v>.*)$`), []string{"tacacs server", "radius server"}, nil},
	{"tacacs_radius_key", "`server-private ... key` in an `aaa group server`", regexp.MustCompile(`^server-private\s+\S+\s+.*?\bkey\s+(?P<v>.*)$`), nil, nil},
	{"local_password", "Junos `encrypted-password` or `plain-text-password-value`", regexp.MustCompile(`^(?:encrypted-password|plain-text-password-value)` + junosValue), nil, nil},
	{"local_password", "`username ... secret` or `username ... password`", regexp.MustCompile(`^username\s+\S+.*?\s(?:secret|password)\s+(?P<v>.*)$`), nil, usernameValues},
	{"local_password", "`password` under `line vty`, `line con` or `line aux`", regexp.MustCompile(`^password\s+(?P<v>.*)$`), []string{"line"}, nil},
	{"snmp_secret", "Junos `community NAME {` in `snmp`", regexp.MustCompile(`^community\s+(?P<v>.*?)\s*\{?\s*$`), []string{"snmp"}, nil},
	{"snmp_secret", "Junos `authentication-password`, `privacy-password`, `authentication-key`, `privacy-key` and `community-name` in `snmp`", regexp.MustCompile(`^(?:authentication-password|privacy-password|authentication-key|privacy-key|community-name)` + junosValue), []string{"snmp"}, nil},
	{"snmp_secret", "`snmp-server community`", regexp.MustCompile(`^snmp-server\s+community\s+(?P<v>.*)$`), nil, nil},
	{"snmp_secret", "`snmp-server user ... auth|priv`", regexp.MustCompile(`^snmp-server\s+user\s+.*?\s(?:auth|priv)\s+\S+\s+(?P<v>.*)$`), nil, snmpUserValues},
	{"snmp_secret", "the community in `snmp-server host`", regexp.MustCompile(`^snmp-server\s+host\s+\S+(?:\s+vrf\s+\S+)?(?:\s+(?:traps|informs))?(?:\s+version\s+(?:1|2c|3\s+(?:auth|noauth|priv)))?\s+(?P<v>.*)$`), nil, hostCommunity},
	{"routing_protocol_key", "`neighbor ... password`", regexp.MustCompile(`^neighbor\s+\S+\s+password\s+(?P<v>.*)$`), nil, nil},
	{"routing_protocol_key", "`authentication-key` and `authentication key`, also `ip ospf` and `isis`", regexp.MustCompile(`^(?:ip\s+ospf\s+|isis\s+)?authentication[- ]key\s*(?P<v>[^;]*?);?\s*$`), nil, nil},
	{"routing_protocol_key", "`message-digest-key ... md5`", regexp.MustCompile(`^(?:ip\s+ospf\s+)?message-digest-key\s+\d+\s+md5\s+(?P<v>.*)$`), nil, nil},
	{"private_key_or_certificate", "a `-----BEGIN ... PRIVATE KEY-----` or `-----BEGIN CERTIFICATE-----` line", regexp.MustCompile(`(?P<v>-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----)`), nil, nil},
	{"private_key_or_certificate", "Junos `private-key`", regexp.MustCompile(`^private-key` + junosValue), nil, nil},
}

// secretFormsSentence says what is counted, from the rules, so that a 0 is not read as "no secret of any form".
func secretFormsSentence() string {
	var parts []string
	for _, k := range secretKinds {
		var forms []string
		for _, r := range secretRules {
			if r.kind == k {
				forms = append(forms, r.form)
			}
		}
		parts = append(parts, fmt.Sprintf("`%s`: %s", k, strings.Join(forms, "; ")))
	}
	return "Counted are these forms only, so a 0 is a 0 of these forms and not of every secret a device may hold: " + strings.Join(parts, ". ") + "."
}

// maskedValue is what a device or Oxidized put in place of a value: Junos's own mark, and the marks of Oxidized 0.37.0's
// filters (`<configuration removed>`, `<secret hidden>`, `<radius secret hidden>`, `<secret removed>` and Junos's
// `community <hidden> {`).
var maskedValue = regexp.MustCompile(`SECRET-DATA|<configuration removed>|<secret hidden>|<radius secret hidden>|<secret removed>|<hidden>`)

// typeDigit is the number that says how a value is encoded (`7 <value>`).
var typeDigit = regexp.MustCompile(`^\d\s+`)

// stripBlockComments takes out the `/* ... */` comments of a Junos configuration, which may run over lines and talk about
// passwords, except the mark the device writes for a masked value.
func stripBlockComments(cfg string) string {
	if !isBraceFormat(cfg) {
		return cfg // only Junos has these comments; on another platform `/*` is text
	}
	const mark = "/* SECRET-DATA */"
	var out strings.Builder
	for len(cfg) > 0 {
		i := strings.Index(cfg, "/*")
		if i < 0 {
			out.WriteString(cfg)
			break
		}
		out.WriteString(cfg[:i])
		j := strings.Index(cfg[i:], "*/")
		if j < 0 {
			out.WriteString(cfg[i:])
			break
		}
		if comment := cfg[i : i+j+2]; comment == mark {
			out.WriteString(mark)
		}
		cfg = cfg[i+j+2:]
	}
	return out.String()
}

// secretCounts counts the statements of a configuration that hold a secret, by kind. Every kind of secretKinds is in the
// result, 0 and 0 where there is none.
func secretCounts(cfg string) map[string]secretCount {
	out := map[string]secretCount{}
	for _, k := range secretKinds {
		out[k] = secretCount{}
	}
	for _, line := range configLines(stripBlockComments(cfg)) {
		if kind, masked, ok := classifyStatement(line); ok {
			c := out[kind]
			if masked {
				c.Masked++
			} else {
				c.WithValue++
			}
			out[kind] = c
		}
	}
	return out
}

// classifyStatement says whether a line of configLines is a statement that holds a secret: its kind, and whether the value is
// masked (replaced by a mark, or missing). ok is false for any other line.
func classifyStatement(line string) (kind string, masked, ok bool) {
	path, text, _ := strings.Cut(line, "\x00")
	masked0 := isMasked(text)
	blocks := strings.Split(path, "\x1f")
	for _, rule := range secretRules {
		if len(rule.under) > 0 && !underAny(blocks, rule.under) {
			continue
		}
		m := rule.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		v := strings.Trim(typeDigit.ReplaceAllString(strings.TrimSpace(m[rule.re.SubexpIndex("v")]), ""), `"`)
		if rule.values != nil {
			vals := rule.values(text)
			if len(vals) == 0 {
				return "", false, false // the line names no secret at all
			}
			return rule.kind, !anyValueLeft(vals), true
		}
		return rule.kind, v == "" || maskedValue.MatchString(text) || masked0, true
	}
	return "", false, false
}

// anyValueLeft reports a value among the words that is not a mark.
func anyValueLeft(values []string) bool {
	for _, v := range values {
		if !maskedValue.MatchString(v) {
			return true
		}
	}
	return false
}

// underAny reports that one of the blocks is, or starts with the word of, one of names.
func underAny(blocks, names []string) bool {
	for _, b := range blocks {
		for _, n := range names {
			if b == n || strings.HasPrefix(b, n+" ") {
				return true
			}
		}
	}
	return false
}

// kindsWithValue are the kinds of which the configuration has at least one statement with a value.
func kindsWithValue(c map[string]secretCount) []string {
	var out []string
	for _, k := range secretKinds {
		if c[k].WithValue > 0 {
			out = append(out, k)
		}
	}
	return out
}

// secretsSentence is the counts as one note line: each kind, its name from the fixed list, and the two numbers.
func secretsSentence(c map[string]secretCount) string {
	var parts []string
	for _, k := range secretKinds {
		parts = append(parts, fmt.Sprintf("`%s` %d with a value, %d masked or without one", k, c[k].WithValue, c[k].Masked))
	}
	return strings.Join(parts, "; ")
}

// secretsEvidence is the counts for the evidence file: the same names and numbers.
func secretsEvidence(c map[string]secretCount) map[string]any {
	out := map[string]any{}
	for _, k := range secretKinds {
		out[k] = map[string]int{"with_value": c[k].WithValue, "masked_or_missing": c[k].Masked}
	}
	return out
}

// labConfigKinds are the kinds of secret that the lab device's own startup config has at all, so that a 0 in a backup is
// not read as "left out" where the device had none to leave out. The config is read here and never printed.
func (r *l49Run) labConfigKinds() ([]string, error) {
	p, err := r.l.startupConfigPath()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	kinds := kindsWithValue(secretCounts(string(raw)))
	// A Junos device has a root password that its startup config does not hold (L101).
	if strings.HasPrefix(r.l.p.name, "juniper") && !slices.Contains(kinds, "enable_or_root_password") {
		kinds = append(kinds, "enable_or_root_password")
		slices.SortFunc(kinds, func(a, b string) int { return slices.Index(secretKinds, a) - slices.Index(secretKinds, b) })
	}
	return kinds, nil
}

// hidesKinds are the kinds that Oxidized's model for a platform is read to hide with remove_secret (from its filters in
// 0.37.0). An expectation, not a result: phase E is INVALID only if its backup is the same as phase C's although C held a
// value of one of these.
func hidesKinds(platformName string) []string {
	switch platformName {
	case "arista_eos":
		return []string{"local_password", "enable_or_root_password"}
	case "cisco_nxos":
		return []string{"tacacs_radius_key", "local_password"}
	case "cisco_iosxe":
		return []string{"tacacs_radius_key", "local_password", "enable_or_root_password"}
	case "juniper_vjunos-router", "juniper_vsrx":
		return []string{"tacacs_radius_key", "local_password"}
	}
	return nil
}

// settingDidNotAct reports that phase C held a value of a kind that remove_secret should hide on the platform, and no such kind
// has fewer values in phase E: the setting did not act, whatever the two backups look like.
func settingDidNotAct(platformName string, heldC, heldE map[string]secretCount) bool {
	had := false
	for _, k := range hidesKinds(platformName) {
		if heldC[k].WithValue == 0 {
			continue
		}
		had = true
		if heldE[k].WithValue < heldC[k].WithValue {
			return false
		}
	}
	return had
}

// oxidizedMark is what Oxidized puts in place of a value it hides (its 0.37.0 filters). Junos's own mark is not one.
var oxidizedMark = regexp.MustCompile(`<(?:secret hidden|secret removed|configuration removed|radius secret hidden|hidden)>`)

// hasOxidizedMark reports a mark of Oxidized in a backup: with remove_secret false there must be none.
func hasOxidizedMark(cfg string) bool { return oxidizedMark.MatchString(cfg) }

// kindsSentence names kinds, or says there are none.
func kindsSentence(kinds []string) string {
	if len(kinds) == 0 {
		return "none"
	}
	return "`" + strings.Join(kinds, "`, `") + "`"
}

// secretsDropped reports a kind that has fewer statements with a value in after than in before.
func secretsDropped(before, after map[string]secretCount) bool {
	for _, k := range secretKinds {
		if after[k].WithValue < before[k].WithValue {
			return true
		}
	}
	return false
}
