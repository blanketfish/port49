package platform

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
)

func testSecret(t *testing.T) string {
	t.Helper()
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return "Zq" + hex.EncodeToString(b[:])
}

func TestAnOrdinaryNamePrintsAsWritten(t *testing.T) {
	for _, s := range []string{"leaf1", "core.example.net", "nokia_srlinux", "backup-hosts", "alice@example.com", "key-vault-7",
		"secret-santa", "password_reset"} {
		if got := Name(s); got != s {
			t.Errorf("Name(%q) = %s", s, got)
		}
	}
	for _, s := range []string{"röuter", "Rack 4 leaf", "spiffe://port49.test/host/ox", "system:serviceaccount:netops:oxidized",
		"CN=Staff CA,O=Example Corp", "10.0.0.0/8"} {
		if got := Name(s); got != `"`+s+`"` {
			t.Errorf("Name(%q) = %s, want it quoted and whole", s, got)
		}
	}
	if got := Name("a\nport49d: forged"); strings.Contains(got, "\n") {
		t.Errorf("a name forged a line: %s", got)
	}
}

// A secret is hidden before the text is cut: cut first, the word or the quote that gives it away is gone.
func TestASecretInANameIsHiddenWhereverTheCutFalls(t *testing.T) {
	secret := testSecret(t)
	for _, command := range []string{"snmp-server community " + secret, `x "snmp-server community ` + secret + `"`,
		"enable secret 0 " + secret, "password=" + secret} {
		for pad := 0; pad < 2*nameLimit; pad += 7 {
			s := strings.Repeat("r", pad) + " " + command + strings.Repeat(" tail", 60)
			if got := Name(s); strings.Contains(got, secret[:8]) {
				t.Fatalf("pad %d: %s", pad, strings.ReplaceAll(got, secret, "<SECRET>"))
			}
		}
	}
}

func TestALineRedactorHidesWhatALineQuotesAndLeavesTheRest(t *testing.T) {
	secret := testSecret(t)
	var out bytes.Buffer
	values := &FileSecrets{}
	values.Add([]string{"/srv/enable secret 0 " + secret, "leaf1", "/etc/port49/key/enc"})
	l := NewLineRedactor(&out, AllRedactions, values)
	plain := "port49d: run `port49 token`, then `port49 revoke --lift`: device leaf1, file \"/etc/port49/key/enc\" and " +
		"/etc/port49/key/enc\nport49d: the next\n"
	if _, err := l.Write([]byte(plain)); err != nil || out.String() != plain {
		t.Errorf("%v: an ordinary line is changed:\n%s", err, out.String())
	}
	out.Reset()
	line := "port49d: role \"snmp-server community " + secret + "\", file /srv/enable secret 0 " + secret + ".lock\n"
	if n, err := l.Write([]byte(line)); n != len(line) || err != nil || strings.Contains(out.String(), secret) ||
		!strings.HasPrefix(out.String(), `port49d: role "snmp-server community `+Redacted+`", file /srv/enable secret `) {
		t.Errorf("%d %v:\n%s", n, err, strings.ReplaceAll(out.String(), secret, "<SECRET>"))
	}
}
