package platform

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// wordsRecord is one command as the three forms a device sends it reach a
// record: raw pairs, the vector, and one `cmd` holding the whole line (Junos).
// It returns each form after redaction, joined.
func wordsRecord(rules []Redaction, line string) (raw, vector, whole string) {
	words := strings.Fields(line)
	pairs := []string{"service=shell", "cmd=" + words[0]}
	for _, w := range words[1:] {
		pairs = append(pairs, "cmd-arg="+w)
	}
	r, v, _ := RedactRecord(rules, append(pairs, "cmd-arg=<cr>"), words)
	w, _, _ := RedactRecord(rules, []string{"service=shell", "cmd=" + line + " <cr>"}, []string{line})
	return strings.Join(r, " "), strings.Join(v, " "), strings.Join(w, " ")
}

// wordsSecrets are commands that carry a secret, `S`, per platform: the full
// path, and the same typed inside a mode or below `edit`, where the words
// before the secret are missing. Each must come out of every form of the record
// without the secret.
var wordsSecrets = map[string][]string{
	"cisco_iosxe": {
		"test aaa group tacacs+ bob S legacy", "test aaa group radius server 10.0.0.1 bob S new-code",
		"crypto pki import tp pem terminal S", "crypto pki import tp pem url flash:x S", "crypto pki import tp pkcs12 flash:x S",
		"crypto pki import tp pkcs12 flash:x password S", "crypto pki export tp pem terminal 3des S", "crypto pki export tp pkcs12 flash:x S",
		"crypto ca import tp pkcs12 flash:x S", "crypto key export rsa k pem terminal 3des S",
		"server-key 7 S", "server-key S", "client 10.0.0.1 server-key 0 S", "client 10.0.0.1 vrf m server-key S",
		"sap pmk S mode-list gcm-encrypt", "snmp mib community-map S context c", "snmp-server mib community-map S context c",
		"key-string S", "password S", "enable secret S", "ip nhrp authentication S", "glbp 1 authentication text S", "vrrp 1 authentication S",
		"digest secret 0 S", "l2tp tunnel password S", "authentication username u password S", "credentials username u password S realm r",
	},
	"cisco_nxos": {
		"test aaa group g bob S", "test aaa server tacacs+ 10.0.0.1 vrf management bob S",
		"crypto ca import tp pkcs12 bootflash:f S", "crypto ca export tp pkcs12 bootflash:f S",
		"configure terminal ; key chain k macsec ; key 1000 ; key-octet-string 7 S cryptographic-algorithm AES_128_CMAC",
		"configure terminal ; aaa server radius dynamic-author ; server-key 7 S", "configure terminal ; interface e1/1 ; cts manual ; sap pmk S",
		"snmp-server mib community-map S context c", "fcsp dhchap password 0 S", "bfd authentication keyed-sha1 keyid 1 hex-key S",
		"cts device-id x password S", "vtp password S", "username bob password 5 S role network-admin",
	},
	"arista_eos": {
		"passphrase S", "passphrase 7 S", "username bob secret 0 S", "email ; auth password S", "secret 7 S", "neighbor 10.0.0.1 password S",
		"key 0100 7 S", "ip ospf message-digest-key 1 md5 7 S",
	},
	"juniper_junos": {
		"request security pki local-certificate enroll certificate-id x challenge-password S domain-name d",
		"set security pki auto-re-enrollment certificate-id x challenge-password S", "set challenge-password S",
		"set snmp v3 usm local-engine user u privacy-aes128 privacy-key S", "set privacy-aes128 privacy-key S", "set privacy-password S",
		"set interfaces pp0 unit 0 ppp-options chap default-chap-secret S", "set interfaces pp0 unit 0 ppp-options pap local-password S",
		"set interfaces pp0 unit 0 ppp-options pap default-password S", "set default-chap-secret S",
		"set access profile p client c chap-secret S", "set chap-secret S", "set pap-password S", "set simple-password S",
		"set protocols ospf area 0 interface x authentication simple-password S",
		"set access radius-server 10.0.0.1 preauthentication-secret S",
		"set snmp trap-group S targets 10.0.0.1", "set trap-group S targets 10.0.0.1",
		"set snmp community S authorization read-only", "set community S authorization read-only", "set community S", "edit community S",
		"set snmp v3 snmp-community i community-name S security-name n", "set community-name S",
		"set security macsec connectivity-association ca pre-shared-key cak S", "set cak S",
		"set system tacplus-server 10.0.0.1 secret S", "set secret S", "set authentication-key 1 type md5 value S",
	},
	"cisco_xr": {
		"challenge-password S", "challenge-password clear S", "sftp-password S",
		"snmp-server community-map S context c", "server-key 7 S",
	},
	"nokia_srlinux": {
		"secret-key S", "set / system aaa server-group port49 server 10.0.0.1 tacacs secret-key S",
		"set system aaa server-group port49 server 10.0.0.1 tacacs secret-key S", "tacacs secret-key S",
		"set / system aaa authentication user bob password S",
	},
}

// A secret is made at run time, so no literal in this file can be mistaken for
// one, and a pattern cannot pass by matching a word of the test's own.
func wordsSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "Zq" + hex.EncodeToString(b)
}

func TestTheWordsOfEachPlatformHideASecretInEveryForm(t *testing.T) {
	for name, lines := range wordsSecrets {
		t.Run(name, func(t *testing.T) {
			secret := wordsSecret(t)
			rules := Redactions(name)
			for _, line := range lines {
				words := strings.Fields(line)
				words[slices.Index(words, "S")] = secret
				typed := strings.Join(words, " ")
				raw, vector, whole := wordsRecord(rules, typed)
				for form, got := range map[string]string{"raw": raw, "vector": vector, "whole": whole} {
					if strings.Contains(got, secret) {
						t.Errorf("%s: the %s form keeps the secret: %q", line, form, strings.ReplaceAll(got, secret, "S"))
					}
				}
			}
		})
	}
}

// wordsHarmless are lines an operator types or a configuration holds, none
// with a secret: every one must come out of every form as it went in.
var wordsHarmless = map[string][]string{
	"cisco_iosxe": {"ntp server 10.0.0.1 prefer", "server 10.0.0.1", "server name t1", "aaa group server tacacs+ port49", "default interface Gi1",
		"default-information originate", "neighbor 10.0.0.1 local-as 65001", "crypto pki import l73 certificate", "crypto pki trustpoint tp",
		"crypto pki enroll tp", "crypto pki authenticate tp",
		"ip community-list standard x permit 65000:1", "set community 65000:1 additive", "show interfaces description", "show privilege", "username bob privilege 15", "passive-interface default",
		"show aaa servers", "show logging", "sap 1", "test cable-diagnostics tdr interface Gi1", "copy running-config startup-config",
		"aaa authorization exec default group port49 local",
		"aaa accounting commands 15 default start-stop group port49", "aaa authorization commands 1 default group port49 local"},
	"cisco_nxos": {"ntp server 10.0.0.1 use-vrf management", "crypto ca import l73 certificate", "crypto ca trustpoint tp", "crypto ca authenticate tp",
		"default interface Ethernet1/1", "vrf context management", "send-community", "show role", "feature tacacs+", "install all nxos bootflash:n",
		"log trap 6", "aaa authorization config-commands default group port49 local", "aaa accounting default group port49",
		"username bob passphrase lifetime 99999 warntime 14 gracetime 3"},
	"arista_eos": {"default interface Ethernet1", "neighbor 10.0.0.1 local-as 65001 no-prepend", "ntp server 10.0.0.1 local-interface Ma1",
		"ip access-list local", "show running-config diffs", "passive-interface default", "service routing protocols model multi-agent",
		"aaa authorization commands all default group port49 local", "aaa accounting commands all default start-stop group port49"},
	"juniper_junos": {"show route protocol local terse", "show route table default.inet.0 extensive", "set routing-options autonomous-system 65000",
		"show ppp interface pp0 extensive", "request system snapshot", "show configuration snmp", "show security pki ca-certificate detail",
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24", "show chassis hardware detail", "set snmp trap-options source-address 10.0.0.1",
		"traceroute 10.0.0.1 no-resolve", "set system syslog host 10.0.0.1 any any",
		"set system authentication-order tacplus", "show security macsec connectivity-association ca statistics", "set system accounting events [ login change-log interactive-commands ]"},
	"cisco_xr": {"crypto ca import l73 certificate", "ntp server 10.0.0.1", "show crypto ca certificates",
		"aaa authorization exec default group port49 local", "aaa accounting commands default start-stop group port49"},
	"nokia_srlinux": {"info from running system aaa server-group port49", "set / system aaa server-group port49 type tacacs",
		"set / network-instance default type default", "info from state network-instance default protocols bgp neighbor", "show network-instance default route-table"},
}

func TestHarmlessLinesStayWholeOnEveryPlatform(t *testing.T) {
	for name, lines := range wordsHarmless {
		t.Run(name, func(t *testing.T) {
			rules := Redactions(name)
			for _, line := range lines {
				raw, vector, whole := wordsRecord(rules, line)
				if strings.Contains(raw+vector+whole, Redacted) {
					t.Errorf("%s loses words: raw %q, vector %q, whole %q", line, raw, vector, whole)
				}
			}
		})
	}
}

// The example device configurations the repo ships (deploy/device-aaa) are
// what an operator pastes in: every line of one that names no key, secret or
// password is a line port49 must log whole, on the platform it is for. The one
// exception is `aaa authentication ...`, where the abbreviation rule of spec
// §5.8 hides the words after `authentication` and always did.
func TestTheExampleDeviceConfigurationsStayWhole(t *testing.T) {
	files := map[string]string{
		"cisco_iosxe.cfg": "cisco_iosxe", "cisco_nxos.cfg": "cisco_nxos", "arista_eos.cfg": "arista_eos", "cisco_iosxr.cfg": "cisco_xr",
		"juniper_junos.set": "juniper_junos",
	}
	n := 0
	for file, name := range files {
		raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "device-aaa", file))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			low := strings.ToLower(line)
			if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "#") ||
				strings.HasPrefix(low, "aaa authentication ") || strings.Contains(low, "key") || strings.Contains(low, "secret") || strings.Contains(low, "password") {
				continue
			}
			n++
			if r, v, w := wordsRecord(Redactions(name), line); strings.Contains(r+v+w, Redacted) {
				t.Errorf("%s: %q loses words: %q %q %q", file, line, r, v, w)
			}
		}
	}
	if n < 40 {
		t.Fatalf("only %d lines of the example configurations were checked", n)
	}
}

// A leading `*` in `after` is a word read by its ending, and only whole: no
// abbreviation of it counts, so `*local-password` hides what follows
// `local-password` and nothing after `local` or `loc`.
func TestAnAfterWithALeadingStarReadsEndingsAndNeverAbbreviations(t *testing.T) {
	rules := []Redaction{{Match: []string{"**"}, After: "*-password"}, {Match: []string{"**"}, After: "*local-password"}}
	secret := wordsSecret(t)
	for line, hidden := range map[string]bool{
		"set pap-password " + secret:              true,
		"set PAP-Password " + secret:              true,
		"set local-password " + secret:            true,
		"set x-local-password " + secret:          true,
		"x-password " + secret:                    true,
		"show route protocol local terse":         false,
		"set pap-pass " + secret:                  false,
		"set loc " + secret:                       false,
		"aaa authorization exec default x":        false,
		"set password-x " + secret:                false,
		"set my-password-file " + secret:          false,
		"set apassword " + secret:                 false,
		"set default-password-length 8 " + secret: false,
	} {
		_, vector, whole := wordsRecord(rules, line)
		if got := !strings.Contains(vector, secret) && strings.Contains(line, secret); got != (hidden && strings.Contains(line, secret)) {
			t.Errorf("%q: the vector %q, hidden %v, want %v", line, vector, got, hidden)
		}
		if strings.Contains(line, secret) && hidden == strings.Contains(whole, secret) {
			t.Errorf("%q: the whole form %q, want hidden %v", line, whole, hidden)
		}
		if !strings.Contains(line, secret) && strings.Contains(vector+whole, Redacted) {
			t.Errorf("%q loses words: %q", line, vector)
		}
	}
}

func TestAnAfterWithAStarAloneIsRefused(t *testing.T) {
	for _, after := range []string{"*", "**", "*a*", "a*"} {
		if err := (Redaction{Match: []string{"**"}, After: after}).check(); err == nil || !strings.Contains(err.Error(), "may only stand at the start") {
			t.Errorf("%q: %v", after, err)
		}
	}
	if err := (Redaction{Match: []string{"**"}, After: "*-password"}).check(); err != nil {
		t.Fatal(err)
	}
}
