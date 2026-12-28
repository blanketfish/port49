//go:build lab

package lab

import (
	"fmt"
	"os"
	"regexp"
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

// secretRule recognises one statement of a kind. re runs on the statement's text (the value, when there is one, is the
// group v); under, when not empty, names blocks of which one has to be above the statement (a Junos block header's
// first word, or an IOS XE `tacacs server NAME` line).
type secretRule struct {
	kind  string
	re    *regexp.Regexp
	under []string
}

const junosValue = `\s*(?P<v>[^;]*?);?\s*$`

var secretRules = []secretRule{
	// first match wins, so the root's password is told from a user's before the general rule
	{"enable_or_root_password", regexp.MustCompile(`^(?:encrypted-password|plain-text-password-value)` + junosValue), []string{"root-authentication"}},
	{"enable_or_root_password", regexp.MustCompile(`^enable\s+(?:secret|password)\s*(?P<v>.*)$`), nil},
	{"tacacs_radius_key", regexp.MustCompile(`^secret` + junosValue), []string{"tacplus-server", "radius-server", "tacplus", "radius"}},
	{"tacacs_radius_key", regexp.MustCompile(`^(?:tacacs|radius)-server\b.*?\bkey\b\s*(?P<v>.*)$`), nil},
	{"tacacs_radius_key", regexp.MustCompile(`^key\b\s*(?P<v>.*)$`), []string{"tacacs server", "radius server"}},
	{"local_password", regexp.MustCompile(`^(?:encrypted-password|plain-text-password-value)` + junosValue), nil},
	{"local_password", regexp.MustCompile(`^username\s+\S+.*?\s(?:secret|password)\s+(?P<v>.*)$`), nil},
	{"snmp_secret", regexp.MustCompile(`^community\s+(?P<v>.*?)\s*\{?\s*$`), []string{"snmp"}},
	{"snmp_secret", regexp.MustCompile(`^(?:authentication-password|privacy-password)` + junosValue), []string{"snmp"}},
	{"snmp_secret", regexp.MustCompile(`^snmp-server\s+community\s+(?P<v>\S+)`), nil},
	{"snmp_secret", regexp.MustCompile(`^snmp-server\s+user\s+.*?\s(?:auth|priv)\s+\S+\s+(?P<v>\S+)`), nil},
	{"routing_protocol_key", regexp.MustCompile(`^neighbor\s+\S+\s+password\s+(?P<v>.*)$`), nil},
	{"routing_protocol_key", regexp.MustCompile(`^(?:ip\s+ospf\s+|isis\s+)?authentication[- ]key\s*(?P<v>[^;]*?);?\s*$`), nil},
	{"routing_protocol_key", regexp.MustCompile(`^(?:ip\s+ospf\s+)?message-digest-key\s+\d+\s+md5\s+(?P<v>.*)$`), nil},
	{"private_key_or_certificate", regexp.MustCompile(`(?P<v>-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----)`), nil},
	{"private_key_or_certificate", regexp.MustCompile(`^private-key` + junosValue), nil},
}

// maskedValue is a value that the device or Oxidized replaced: Junos's SECRET-DATA, and Oxidized's `<secret hidden>` or
// `<secret removed>`.
var maskedValue = regexp.MustCompile(`(?i)SECRET-DATA|<[^>\s]*(?:secret|hidden|removed)`)

// typeDigit is the number that says how a value is encoded (`7 <value>`).
var typeDigit = regexp.MustCompile(`^\d\s+`)

// stripBlockComments takes out the `/* ... */` comments of a Junos configuration, which may run over lines and talk about
// passwords, except the mark the device writes for a masked value.
func stripBlockComments(cfg string) string {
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
		path, text, _ := strings.Cut(line, "\x00")
		masked := isMasked(text)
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
			c := out[rule.kind]
			if v == "" || maskedValue.MatchString(v) || masked {
				c.Masked++
			} else {
				c.WithValue++
			}
			out[rule.kind] = c
			break
		}
	}
	return out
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
	return kindsWithValue(secretCounts(string(raw))), nil
}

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
