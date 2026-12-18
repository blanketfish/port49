package platform

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/printsafe"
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

// What another package cut before the line was written: its start gone, or its end, with nothing quoted.
func TestALineRedactorHidesAPieceOfACutValue(t *testing.T) {
	secret := testSecret(t)
	var out bytes.Buffer
	for _, v := range []string{"/srv/enable secret 0 " + secret, "password=" + secret + "/state"} {
		values := &FileSecrets{}
		values.Add([]string{v})
		l := NewLineRedactor(&out, AllRedactions, values)
		for limit := 12; limit <= len(v)+6; limit++ {
			for _, cut := range []string{printsafe.Tail(v, limit), printsafe.Tail(v+"/a.json", limit), printsafe.Line(v, limit),
				printsafe.Line("open "+v, limit)} {
				out.Reset()
				if _, err := l.Write([]byte("port49d: file " + cut + ": no such file\n")); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(out.String(), secret[len(secret)-minPiece:]) || strings.Contains(out.String(), secret[:minPiece]) ||
					!strings.HasSuffix(out.String(), ": no such file\n") {
					t.Errorf("limit %d: %s", limit, out.String())
				}
			}
		}
	}
	out.Reset()
	plain := "port49d: file …k/port49/state/crl.pem: no such file, and …\n"
	values := &FileSecrets{}
	values.Add([]string{"enable secret 0 " + secret})
	if _, err := NewLineRedactor(&out, AllRedactions, values).Write([]byte(plain)); err != nil || out.String() != plain {
		t.Errorf("%v: an ordinary line is changed: %s", err, out.String())
	}
}

// A secret in a name is hidden whole wherever the cut falls in it, and whatever space parts it from its word.
func TestASecretInANameIsHiddenWhereverTheCutFalls(t *testing.T) {
	secret := testSecret(t)
	for _, command := range []string{"snmp-server community " + secret, `x "snmp-server community ` + secret + `"`,
		"enable secret 0 " + secret, "password=" + secret, "snmp-server\tcommunity\t" + secret, "password\n" + secret} {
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
