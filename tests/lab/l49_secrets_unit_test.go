//go:build lab

package lab

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// secretFixture is one platform's configuration with a statement of each kind, and the values that are in it.
type secretFixture struct {
	cfg    string
	values []string
	want   map[string]int // kind -> statements with a value
}

func makeFixture(t *testing.T, platform string) secretFixture {
	t.Helper()
	v := make([]string, 8)
	for i := range v {
		v[i] = fixtureSecret(t)
	}
	f := secretFixture{values: v}
	switch platform {
	case "junos":
		f.cfg = fmt.Sprintf(`version 23.4R2-S2.1;
system {
    host-name srx1;
    /* The old password %s was changed. */
    root-authentication {
        encrypted-password "%s";
    }
    login {
        user admin {
            authentication {
                encrypted-password "%s";
            }
        }
    }
    tacplus-server {
        10.0.0.1 {
            secret "%s";
        }
    }
}
snmp {
    community %s {
        authorization read-only;
    }
}
protocols {
    bgp {
        group x {
            authentication-key "%s";
        }
    }
}
security {
    certificates {
        local c1 {
            "-----BEGIN RSA PRIVATE KEY-----";
        }
    }
}
`, v[7], v[0], v[1], v[2], v[3], v[4])
		f.want = map[string]int{"enable_or_root_password": 1, "local_password": 1, "tacacs_radius_key": 1, "snmp_secret": 1,
			"routing_protocol_key": 1, "private_key_or_certificate": 1}
	case "eos":
		f.cfg = fmt.Sprintf(`hostname leaf1
username admin privilege 15 role network-admin secret sha512 %s
enable secret 5 %s
tacacs-server host 10.0.0.1 key 7 %s
snmp-server community %s ro
router bgp 65000
   neighbor 10.0.0.2 password 7 %s
`, v[0], v[1], v[2], v[3], v[4])
		f.want = map[string]int{"local_password": 1, "enable_or_root_password": 1, "tacacs_radius_key": 1, "snmp_secret": 1, "routing_protocol_key": 1}
	case "nxos":
		f.cfg = fmt.Sprintf(`hostname nx1
username admin password 5 %s role network-admin
tacacs-server host 10.0.0.1 key 7 %s
snmp-server community %s group network-operator
snmp-server user u1 auth sha %s priv aes-128 %s
router bgp 65000
  neighbor 10.0.0.2
    password 3 %s
interface Ethernet1/1
  ip ospf message-digest-key 1 md5 3 %s
`, v[0], v[1], v[2], v[3], v[4], v[5], v[6])
		// the `password` line under a neighbor is a statement of its own on NX-OS; the rule reads `neighbor X password V` only
		f.want = map[string]int{"local_password": 1, "tacacs_radius_key": 1, "snmp_secret": 2, "routing_protocol_key": 1}
	case "iosxe":
		f.cfg = fmt.Sprintf(`hostname xe1
username breakglass privilege 15 secret 9 %s
enable secret 9 %s
tacacs server t1
 address ipv4 10.0.0.1
 key 7 %s
snmp-server community %s RO
interface GigabitEthernet1
 ip ospf authentication-key %s
`, v[0], v[1], v[2], v[3], v[4])
		f.want = map[string]int{"local_password": 1, "enable_or_root_password": 1, "tacacs_radius_key": 1, "snmp_secret": 1, "routing_protocol_key": 1}
	}
	return f
}

func TestSecretCountsByKindOnEveryPlatform(t *testing.T) {
	for _, p := range []string{"junos", "eos", "nxos", "iosxe"} {
		t.Run(p, func(t *testing.T) {
			f := makeFixture(t, p)
			got := secretCounts(f.cfg)
			for _, k := range secretKinds {
				if got[k].WithValue != f.want[k] || got[k].Masked != 0 {
					t.Errorf("%s: kind %s: %+v, want %d with a value and none masked", p, k, got[k], f.want[k])
				}
			}
			// what the output of the counting says never holds a value
			var said strings.Builder
			said.WriteString(secretsSentence(got))
			ev, _ := json.Marshal(secretsEvidence(got))
			said.Write(ev)
			said.WriteString(kindsSentence(kindsWithValue(got)))
			for _, v := range f.values {
				if strings.Contains(said.String(), v) {
					t.Errorf("%s: the counts say a value of the configuration", p)
				}
			}
			// Oxidized's remove_secret and Junos's masks: the same statements, now without a value
			masked := f.cfg
			for _, v := range f.values {
				masked = strings.ReplaceAll(masked, v, "<secret hidden>")
			}
			gm := secretCounts(masked)
			for _, k := range secretKinds {
				if k == "private_key_or_certificate" {
					continue // the BEGIN line is the statement, not a value that can be replaced
				}
				if gm[k].WithValue != 0 || gm[k].Masked != f.want[k] {
					t.Errorf("%s masked: kind %s: %+v, want 0 with a value and %d masked", p, k, gm[k], f.want[k])
				}
			}
		})
	}
}

func TestSecretCountsReadJunosMasks(t *testing.T) {
	v, w := fixtureSecret(t), fixtureSecret(t)
	// Junos ends every secret line with `## SECRET-DATA`, with the value in front of it when the reader may see it: that is
	// a value. Only a value the device replaced (`/* SECRET-DATA */`) is masked.
	cfg := fmt.Sprintf("system {\n    root-authentication {\n        encrypted-password /* SECRET-DATA */;\n    }\n    tacplus-server {\n"+
		"        10.0.0.1 {\n            secret \"%s\"; ## SECRET-DATA\n        }\n    }\n    login {\n        user a {\n"+
		"            authentication {\n                encrypted-password \"%s\"; ## SECRET-DATA\n            }\n        }\n    }\n}\n", v, w)
	got := secretCounts(cfg)
	if got["enable_or_root_password"] != (secretCount{0, 1}) {
		t.Errorf("the replaced root password: %+v", got["enable_or_root_password"])
	}
	if got["tacacs_radius_key"] != (secretCount{1, 0}) || got["local_password"] != (secretCount{1, 0}) {
		t.Errorf("values followed by the mark: %+v, %+v", got["tacacs_radius_key"], got["local_password"])
	}
	for _, x := range []string{v, w} {
		if strings.Contains(secretsSentence(got), x) {
			t.Error("the sentence holds a value")
		}
	}
	// a statement named in a comment is not a statement
	c := secretCounts("system {\n    /* encrypted-password " + v + "\n       secret x */\n    host-name a;\n}\n")
	for _, k := range secretKinds {
		if c[k] != (secretCount{}) {
			t.Errorf("a comment counts as %s", k)
		}
	}
}

func TestSecretCountsKeepTheKindsApart(t *testing.T) {
	v := fixtureSecret(t)
	// a RADIUS key is the kind of a TACACS+ key; a `secret` outside a server block, or a user's hash, is not
	got := secretCounts("system {\n    radius-server {\n        10.0.0.4 {\n            secret \"" + v + "\";\n        }\n    }\n    other {\n        secret \"" + v + "\";\n    }\n}\n")
	if got["tacacs_radius_key"].WithValue != 1 {
		t.Errorf("a secret outside a server block counts: %+v", got["tacacs_radius_key"])
	}
	if n := len(kindsWithValue(got)); n != 1 {
		t.Errorf("kinds with a value: %d", n)
	}
}

// The lab's own startup configs: the kinds the note says the device has. Only the kinds are printed.
func TestTheLabStartupConfigsHaveTheKindsTheNoteNames(t *testing.T) {
	for file, want := range map[string][]string{
		"eos-startup.cfg":     {"tacacs_radius_key", "local_password"},
		"vjunos-startup.conf": {"tacacs_radius_key", "local_password"},
		"nxos-startup.cfg":    {"tacacs_radius_key", "local_password"},
		"iosxe-startup.cfg":   {"tacacs_radius_key", "local_password", "enable_or_root_password"},
	} {
		raw, err := os.ReadFile(filepath.Join("configs", file))
		if err != nil {
			t.Fatal(err)
		}
		got := kindsWithValue(secretCounts(string(raw)))
		for _, k := range want {
			if !slices.Contains(got, k) {
				t.Errorf("%s: kind %s not found; the kinds found: %s", file, k, kindsSentence(got))
			}
		}
		t.Logf("%s: %s", file, kindsSentence(got))
	}
}

func TestSecretsDroppedSeesAKindThatLostValues(t *testing.T) {
	f := makeFixture(t, "eos")
	before := secretCounts(f.cfg)
	if secretsDropped(before, secretCounts(f.cfg)) {
		t.Error("the same backup dropped a kind")
	}
	// Oxidized hides one kind's values and leaves another's
	hidden := strings.ReplaceAll(f.cfg, f.values[2], "<secret hidden>")
	if !secretsDropped(before, secretCounts(hidden)) {
		t.Error("a kind lost its values and nothing is seen")
	}
}

// Each form the review named, with a value made at run time: it is counted under its kind.
func TestSecretCountsEachFormTheReviewNamed(t *testing.T) {
	for _, c := range []struct{ name, kind, cfg string }{
		{"Junos one-line secret", "tacacs_radius_key", "system {\n    tacplus-server {\n        10.0.0.1 secret \"%s\"; ## SECRET-DATA\n    }\n}\n"},
		{"Junos privacy-key", "snmp_secret", "snmp {\n    v3 {\n        usm {\n            local-engine {\n                user u {\n                    privacy-aes128 {\n                        privacy-key \"%s\"; ## SECRET-DATA\n                    }\n                }\n            }\n        }\n    }\n}\n"},
		{"Junos community-name", "snmp_secret", "snmp {\n    v3 {\n        snmp-community c1 {\n            community-name \"%s\"; ## SECRET-DATA\n        }\n    }\n}\n"},
		{"Junos SNMPv3 authentication-key", "snmp_secret", "snmp {\n    v3 {\n        authentication-sha {\n            authentication-key \"%s\"; ## SECRET-DATA\n        }\n    }\n}\n"},
		{"IOS XE server-private key", "tacacs_radius_key", "aaa group server tacacs+ g1\n server-private 10.0.0.1 key 7 %s\n"},
		{"IOS XE line vty password", "local_password", "line vty 0 4\n password 7 %s\n login\n"},
		{"IOS XE line con password", "local_password", "line con 0\n password %s\n"},
		{"EOS snmp-server host community", "snmp_secret", "snmp-server host 10.0.0.9 version 2c %s\n"},
		{"IOS XE snmp-server host community", "snmp_secret", "snmp-server host 10.0.0.9 traps %s\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := fixtureSecret(t)
			got := secretCounts(fmt.Sprintf(c.cfg, v))
			if got[c.kind] != (secretCount{1, 0}) {
				t.Errorf("kind %s: %+v, want 1 with a value", c.kind, got[c.kind])
			}
			for _, k := range secretKinds {
				if k != c.kind && got[k] != (secretCount{}) {
					t.Errorf("the form also counts as %s", k)
				}
			}
			if strings.Contains(secretsSentence(got), v) {
				t.Error("the sentence holds a value")
			}
		})
	}
}

// Oxidized 0.37.0's own marks, and Junos's, are not values.
func TestTheMarksOfOxidizedAndJunosAreNotValues(t *testing.T) {
	for _, c := range []struct{ kind, cfg string }{
		{"snmp_secret", "snmp-server community <configuration removed> RO\n"},
		{"enable_or_root_password", "enable secret <configuration removed>\n"},
		{"tacacs_radius_key", "tacacs-server host 10.0.0.1 key 7 <secret hidden>\n"},
		{"tacacs_radius_key", "radius-server host 10.0.0.1 key 7 <radius secret hidden>\n"},
		{"local_password", "username a secret <secret removed>\n"},
		{"snmp_secret", "snmp {\n    community <hidden> {\n        authorization read-only;\n    }\n}\n"},
	} {
		got := secretCounts(c.cfg)
		if got[c.kind] != (secretCount{0, 1}) {
			t.Errorf("%s in %q: %+v", c.kind, strings.SplitN(c.cfg, "\n", 2)[0], got[c.kind])
		}
	}
}

// On a platform that is not Junos, a line ending in `{` or a `/*` does not change how the rest is read.
func TestBracesAndCommentMarksOnOtherPlatformsCutNothingOff(t *testing.T) {
	v := fixtureSecret(t)
	w := fixtureSecret(t)
	cfg := "banner motd ^C\nuse {\n/* a banner line\n^C\ntacacs server t1\n address ipv4 10.0.0.1\n key 7 " + v + "\n!\nusername a secret 9 " + fixtureSecret(t) +
		"\ndescription x " + w + " */\n"
	got := secretCounts(cfg)
	if got["tacacs_radius_key"].WithValue != 1 || got["local_password"].WithValue != 1 {
		t.Errorf("after a `{` and a `/*`: %+v %+v", got["tacacs_radius_key"], got["local_password"])
	}
}

func TestTheNoteSaysWhichFormsAreCounted(t *testing.T) {
	said := secretFormsSentence()
	for _, k := range secretKinds {
		if !strings.Contains(said, "`"+k+"`") {
			t.Errorf("kind %s is not in the sentence of forms", k)
		}
	}
	for _, r := range secretRules {
		if !strings.Contains(said, r.form) {
			t.Errorf("the form %q is not in the sentence", r.form)
		}
	}
	if !strings.Contains(said, "a 0 is a 0 of these forms") {
		t.Error("the sentence does not say that a 0 is a 0 of these forms")
	}
}

func TestPhaseEIsInvalidWhenNoKindDropsThoughCHeldSomethingToHide(t *testing.T) {
	f := makeFixture(t, "eos")
	held := secretCounts(f.cfg)
	// the same backup, and a different one that hides nothing of what the model should hide
	if !settingDidNotAct("arista_eos", held, held) {
		t.Error("no kind dropped and C held local passwords: not seen")
	}
	otherLine := strings.Replace(f.cfg, "hostname leaf1", "hostname leaf2", 1)
	if !settingDidNotAct("arista_eos", held, secretCounts(otherLine)) {
		t.Error("a backup that differs in a line that is not a secret is taken for one that acted")
	}
	// the local password hidden: acted
	hidden := strings.ReplaceAll(f.cfg, f.values[0], "<secret hidden>")
	if settingDidNotAct("arista_eos", held, secretCounts(hidden)) {
		t.Error("a kind dropped and the setting is called not acting")
	}
	// nothing the model hides was in C, or C was not counted: nothing to say
	if settingDidNotAct("arista_eos", secretCounts("hostname a\n"), secretCounts("hostname a\n")) || settingDidNotAct("arista_eos", nil, held) {
		t.Error("a phase without values to hide is called not acting")
	}
	// more values than before is not a drop
	if !settingDidNotAct("arista_eos", map[string]secretCount{"local_password": {WithValue: 1}}, map[string]secretCount{"local_password": {WithValue: 2}}) {
		t.Error("a kind with more values than in C is taken for one that dropped")
	}
	// a kind that the model does not hide dropping does not count as acting
	if !settingDidNotAct("arista_eos", map[string]secretCount{"local_password": {WithValue: 1}, "snmp_secret": {WithValue: 2}},
		map[string]secretCount{"local_password": {WithValue: 1}, "snmp_secret": {WithValue: 0}}) {
		t.Error("the drop of a kind the model does not hide counts as the setting acting")
	}
}

func TestABackupWithAMarkOfOxidizedIsSeen(t *testing.T) {
	for cfg, want := range map[string]bool{
		"username a secret sha512 <secret hidden>\n":                true,
		"snmp-server community <configuration removed> ro\n":        true,
		"radius-server host 1.1.1.1 key 7 <radius secret hidden>\n": true,
		"snmp {\n    community <hidden> {\n    }\n}\n":              true,
		"encrypted-password /* SECRET-DATA */;\n":                   false, // Junos's own mark
		"username a secret sha512 " + fixtureSecret(t) + "\n":       false,
	} {
		if got := hasOxidizedMark(cfg); got != want {
			t.Errorf("%q: %v, want %v", strings.SplitN(cfg, "\n", 2)[0], got, want)
		}
	}
}

// A statement that holds more than one secret is masked only when every one of them is: a key that is still there is a
// value, whichever other key Oxidized hid.
func TestAStatementWithTwoSecretsIsMaskedOnlyWhenBothAre(t *testing.T) {
	hid := "<secret hidden>"
	for _, c := range []struct {
		name, kind, cfg string // cfg has %s for the values, in order, 1 or 2
		values          int
		masked          []bool // which of the values are replaced by Oxidized's mark
		wantWithValue   bool
	}{
		{"NX-OS user, first key hidden", "snmp_secret", "snmp-server user u1 network-operator auth md5 %s priv aes-128 %s localizedV2key\n", 2, []bool{true, false}, true},
		{"NX-OS user, second key hidden", "snmp_secret", "snmp-server user u1 network-operator auth md5 %s priv aes-128 %s localizedV2key\n", 2, []bool{false, true}, true},
		{"NX-OS user, both hidden", "snmp_secret", "snmp-server user u1 network-operator auth md5 %s priv aes-128 %s localizedV2key\n", 2, []bool{true, true}, false},
		{"NX-OS user, no cipher name, auth hidden", "snmp_secret", "snmp-server user u1 network-operator auth md5 %s priv %s localizedkey\n", 2, []bool{true, false}, true},
		{"NX-OS user, no cipher name, both hidden", "snmp_secret", "snmp-server user u1 network-operator auth md5 %s priv %s localizedkey\n", 2, []bool{true, true}, false},
		{"IOS XE user, auth hidden", "snmp_secret", "snmp-server user u1 g1 v3 auth sha %s priv aes 128 %s\n", 2, []bool{true, false}, true},
		{"IOS XE user, priv hidden", "snmp_secret", "snmp-server user u1 g1 v3 auth sha %s priv aes 128 %s\n", 2, []bool{false, true}, true},
		{"IOS XE user, both hidden", "snmp_secret", "snmp-server user u1 g1 v3 auth sha %s priv aes 128 %s\n", 2, []bool{true, true}, false},
		{"EOS user, auth hidden", "snmp_secret", "snmp-server user u1 g1 v3 auth sha %s priv aes %s\n", 2, []bool{true, false}, true},
		{"IOS XE username, password hidden", "local_password", "username a privilege 15 password 0 %s secret 9 %s\n", 2, []bool{true, false}, true},
		{"IOS XE username, secret hidden", "local_password", "username a privilege 15 password 0 %s secret 9 %s\n", 2, []bool{false, true}, true},
		{"IOS XE username, both hidden", "local_password", "username a privilege 15 password 0 %s secret 9 %s\n", 2, []bool{true, true}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var args []any
			var vals []string
			for _, m := range c.masked {
				if m {
					args = append(args, hid)
				} else {
					v := fixtureSecret(t)
					vals = append(vals, v)
					args = append(args, v)
				}
			}
			got := secretCounts(fmt.Sprintf(c.cfg, args...))[c.kind]
			want := secretCount{0, 1}
			if c.wantWithValue {
				want = secretCount{1, 0}
			}
			if got != want {
				t.Errorf("%+v, want %+v", got, want)
			}
			for _, v := range vals {
				if strings.Contains(secretsSentence(secretCounts(fmt.Sprintf(c.cfg, args...))), v) {
					t.Error("a value in the sentence")
				}
			}
		})
	}
}

func TestASnmpServerHostWithoutACommunityHoldsNoSecret(t *testing.T) {
	for _, line := range []string{"snmp-server host 10.0.0.9 use-vrf management\n", "snmp-server host 10.0.0.9 version 3 priv someuser\n"} {
		if got := secretCounts(line)["snmp_secret"]; got != (secretCount{}) {
			t.Errorf("%q: %+v", line, got)
		}
	}
}

func TestTheCommunityInSnmpServerHostOnNXOS(t *testing.T) {
	for _, line := range []string{
		"snmp-server host 10.0.0.9 traps version 2c %s udp-port 162\n",
		"snmp-server host 10.0.0.9 informs version 2c %s use-vrf management\n",
		"snmp-server host 10.0.0.9 use-vrf management source-interface mgmt0 traps version 2c %s\n",
	} {
		v := fixtureSecret(t)
		got := secretCounts(fmt.Sprintf(line, v))["snmp_secret"]
		if got != (secretCount{1, 0}) {
			t.Errorf("%q: %+v", strings.Replace(line, "%s", "V", 1), got)
		}
	}
}

// The four forms of `snmp-server user` that Oxidized 0.37.0's filter treats differently, each as the device writes it and
// as the filter leaves it. The filter is /^(snmp-server user \S+ \S+ auth \S+) \S+ (priv \S+) \S+ /: it needs a word
// after the second key, and a space after that word.
func TestTheFourSnmpUserFormsBeforeAndAfterOxidizedsFilter(t *testing.T) {
	hid := "<secret hidden>"
	head := "snmp-server user a network-admin "
	for _, c := range []struct {
		name, written, filtered string // %s are the keys X and Y, in order
		afterFilter             secretCount
	}{
		{"cipher name and localized word", "auth md5 %s priv aes-128 %s localizedV2key", "auth md5 " + hid + " priv aes-128 " + hid + " localizedV2key", secretCount{0, 1}},
		{"no cipher name, a space at the end", "auth md5 %s priv %s localizedkey ", "auth md5 " + hid + " priv %s " + hid + " ", secretCount{1, 0}},
		{"no cipher name, no space at the end", "auth md5 %s priv %s localizedkey", "auth md5 %s priv %s localizedkey", secretCount{1, 0}},
		{"no priv", "auth md5 %s localizedkey", "auth md5 %s localizedkey", secretCount{1, 0}},
	} {
		t.Run(c.name, func(t *testing.T) {
			x, y := fixtureSecret(t), fixtureSecret(t)
			keys := func(form string) string {
				switch strings.Count(form, "%s") {
				case 2:
					return fmt.Sprintf(form, x, y)
				case 1:
					return fmt.Sprintf(form, x)
				}
				return form
			}
			// the filtered no-cipher line keeps only the key after priv
			filtered := c.filtered
			if c.name == "no cipher name, a space at the end" {
				filtered = fmt.Sprintf(filtered, y)
			} else {
				filtered = keys(filtered)
			}
			if got := secretCounts(head + keys(c.written) + "\n")["snmp_secret"]; got != (secretCount{1, 0}) {
				t.Errorf("as written: %+v, want a value", got)
			}
			got := secretCounts(head + filtered + "\n")["snmp_secret"]
			if got != c.afterFilter {
				t.Errorf("after the filter: %+v, want %+v", got, c.afterFilter)
			}
			if strings.Contains(secretsSentence(secretCounts(head+filtered+"\n")), x) || strings.Contains(secretsSentence(secretCounts(head+filtered+"\n")), y) {
				t.Error("a value in the sentence")
			}
		})
	}
}

// The line comparison knows a one-line TACACS+ secret of Junos as one.
func TestAOneLineJunosSecretIsATacacsSecretInTheComparison(t *testing.T) {
	v := fixtureSecret(t)
	base := fmt.Sprintf("system {\n    host-name a;\n    tacplus-server {\n        10.0.0.1 secret \"%s\"; ## SECRET-DATA\n    }\n}\n", v)
	missing, secrets, _, blocks, _ := missingLines(base, without(base, v))
	if missing != 1 || secrets != 1 || len(blocks) != 0 {
		t.Errorf("%d missing, %d secrets, blocks %v", missing, secrets, blocks)
	}
}

// `snmp-server host` with the community and no keyword before it, and the other algorithm names after `auth`.
func TestSnmpServerHostWithoutAKeyword(t *testing.T) {
	for _, line := range []string{
		"snmp-server host 1.1.1.1 %s\n",
		"snmp-server host 1.1.1.1 vrf MGMT %s\n",
		"snmp-server host 1.1.1.1 %s udp-port 1162\n",
	} {
		v := fixtureSecret(t)
		if got := secretCounts(fmt.Sprintf(line, v))["snmp_secret"]; got != (secretCount{1, 0}) {
			t.Errorf("%q: %+v", strings.Replace(line, "%s", "V", 1), got)
		}
		if got := secretCounts(fmt.Sprintf(line, "<secret hidden>"))["snmp_secret"]; got != (secretCount{0, 1}) {
			t.Errorf("%q hidden: %+v", strings.Replace(line, "%s", "V", 1), got)
		}
	}
	// an option is not a community
	for _, line := range []string{"snmp-server host 1.1.1.1 use-vrf mgmt\n", "snmp-server host 1.1.1.1 udp-port 1162\n", "snmp-server host 1.1.1.1 vrf MGMT source-interface lo0\n"} {
		if got := secretCounts(line)["snmp_secret"]; got != (secretCount{}) {
			t.Errorf("%q: %+v", line, got)
		}
	}
}

func TestEveryAuthAlgorithmNameIsPassedOver(t *testing.T) {
	for _, alg := range []string{"md5", "sha", "sha-256", "sha224", "sha256", "sha384", "sha512"} {
		x, y := fixtureSecret(t), fixtureSecret(t)
		line := fmt.Sprintf("snmp-server user a network-admin auth %s <secret hidden> priv aes-128 %s localizedV2key\n", alg, y)
		if got := secretCounts(line)["snmp_secret"]; got != (secretCount{1, 0}) {
			t.Errorf("%s with priv left: %+v", alg, got)
		}
		line = fmt.Sprintf("snmp-server user a network-admin auth %s %s localizedkey\n", alg, x)
		if got := secretCounts(line)["snmp_secret"]; got != (secretCount{1, 0}) {
			t.Errorf("%s: %+v", alg, got)
		}
		line = fmt.Sprintf("snmp-server user a network-admin auth %s <secret hidden> priv aes-128 <secret hidden> localizedV2key\n", alg)
		if got := secretCounts(line)["snmp_secret"]; got != (secretCount{0, 1}) {
			t.Errorf("%s both hidden: %+v", alg, got)
		}
	}
}
