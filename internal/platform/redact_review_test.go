package platform

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// A word that is also an abbreviation of something harmless must not be in
// the table as a plain word: `sftp`, `chap`, `pap`, `simple`, `chal`, `pe`
// and `pk` begin words of ordinary commands, and an audit log must keep them.
func TestOrdinaryCommandsStayWholeInTheLog(t *testing.T) {
	for name, lines := range map[string][]string{
		"cisco_iosxe": {"copy sftp: flash:", "ip sftp source-interface Gi1", "crypto map pe 10 ipsec-isakmp",
			"crypto isakmp profile pe vrf x", "radius server chal address 1.1.1.1", "crypto map pk 10 ipsec-isakmp"},
		"arista_eos": {"copy sftp:10.0.0.1/eos.swi flash:", "copy running-config sftp:x"},
		"cisco_xr":   {"sftp 10.0.0.1 vrf x"},
		"juniper_junos": {"set interfaces pp0 unit 0 ppp-options chap local-name r1",
			"set interfaces pp0 unit 0 ppp-options pap passive", "set class-of-service schedulers simple priority low"},
	} {
		for _, line := range lines {
			if raw, vector, whole := wordsRecord(Redactions(name), line); strings.Contains(raw+vector+whole, Redacted) {
				t.Errorf("%s: %q is logged as %q %q", name, line, vector, whole)
			}
		}
	}
}

// Junos reports each committed change again with the path in brackets, and
// the SNMP community in it is a secret like the one in `set snmp community`.
func TestTheChangeLogLineHidesTheCommunity(t *testing.T) {
	secret := wordsSecret(t)
	for _, line := range []string{"set: [snmp community S] <cr>", "set: [snmp community S authorization] unconfigured -- \"read-only\"<cr>",
		"delete: [snmp community S] <cr>"} {
		typed := strings.Replace(line, "S", secret, 1)
		raw, vector, whole := wordsRecord(Redactions("juniper_junos"), typed)
		if strings.Contains(raw+vector+whole, secret) {
			t.Errorf("%q keeps the community: %q %q %q", line, raw, vector, whole)
		}
	}
}

// An ending of one or two letters would hide most of a line.
func TestAnEndingOfFewLettersIsRefused(t *testing.T) {
	for _, after := range []string{"*e", "*al", "*-"} {
		if err := (Redaction{Match: []string{"**"}, After: after}).check(); err == nil {
			t.Errorf("%q loads", after)
		}
	}
	for _, after := range []string{"*cak", "*pem", "*-password"} {
		if err := (Redaction{Match: []string{"**"}, After: after}).check(); err != nil {
			t.Errorf("%q: %v", after, err)
		}
	}
}

// What decides whether a Junos rule is sent to a device is the list v0.1.0
// shipped, and only the log reads the words added since: an upgrade of
// port49 alone never takes a right away (spec §8). The pinned file is the
// v0.1.0 table.
func TestTheRuleListIsTheVersionZeroOneZeroTable(t *testing.T) {
	raw, err := os.ReadFile("testdata/redact_v0.1.0.yaml")
	if err != nil {
		t.Fatal(err)
	}
	old, err := LoadRedactions(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"default", "cisco_iosxe", "cisco_nxos", "arista_eos", "juniper_junos", "cisco_xr", "nokia_srlinux"} {
		want := slicesOf(old, name)
		got := RuleRedactions(name)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the rule list is not v0.1.0's: %d patterns, want %d", name, len(got), len(want))
		}
	}
	if len(AllRuleRedactions()) != len(slicesOfAll(old)) {
		t.Errorf("AllRuleRedactions has %d patterns, v0.1.0's table %d", len(AllRuleRedactions()), len(slicesOfAll(old)))
	}
}

func slicesOf(table map[string][]Redaction, name string) []Redaction {
	out := append([]Redaction{}, table["default"]...)
	if name != "default" {
		out = append(out, table[name]...)
	}
	for i := range out {
		if kept := keptCommands[name]; kept != nil {
			out[i].kept = kept
		}
	}
	return out
}

func slicesOfAll(table map[string][]Redaction) []Redaction {
	var out []Redaction
	for _, v := range table {
		out = append(out, v...)
	}
	return out
}

// Each word the log table gained since v0.1.0 hides its value in the log and
// is no secret to a rule (RuleRedactions), whichever list a rule is read with.
func TestNewWordsHideInTheLogAndNotInARule(t *testing.T) {
	for name, lines := range map[string][]string{
		"juniper_junos": {"set snmp trap-group * targets *", "set interfaces pp0 unit 0 ppp-options pap local-password *",
			"set snmp v3 snmp-community i community-name *", "set snmp v3 usm local-engine user u privacy-aes128 privacy-key *",
			"set security macsec connectivity-association ca cak *", "set community * authorization read-only",
			"set interfaces * unit * ppp-options chap default-chap-secret *"},
		"cisco_iosxe": {"crypto pki import tp pem terminal *", "crypto pki import tp pkcs12 flash:x *", "server-key 0 *",
			"test aaa group tacacs+ bob * legacy"},
		"nokia_srlinux": {"set / system aaa server-group port49 server 10.0.0.1 tacacs secret-key *"},
	} {
		for _, line := range lines {
			words := strings.Fields(strings.ReplaceAll(line, "*", "Zq1x"))
			if _, hidden := Redact(Redactions(name), words); !hidden {
				t.Errorf("%s: the log keeps the value of %q", name, line)
			}
			if _, hidden := Redact(RuleRedactions(name), words); hidden {
				t.Errorf("%s: a rule like %q would be read as a secret and not sent", name, line)
			}
		}
	}
}
