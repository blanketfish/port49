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
