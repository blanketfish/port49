package platform

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
)

// ordinaryNames is the names an operator might choose and what is printed of each: "" for the name in full, and the
// cost of reading a whole keyword, or three letters of one, as a keyword (spec §5.8) for the rest.
var ordinaryNames = []struct{ name, shown string }{
	{"CN=Corp Root CA,O=Acme Inc,C=US", ""},
	{"CN=Key Services Root,O=Acme", "CN=Key «redacted» «redacted»"},
	{"CN=Acme Key Management CA,O=Acme,C=GB", "CN=Acme Key «redacted» «redacted»"},
	{"CN=Secure Token Service CA,O=Acme", "CN=Secure Token «redacted» «redacted»"},
	{"CN=DigiCert TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US", ""},
	{"CN=Keyfactor Root CA,O=Acme", ""},
	{"CN=Corp Auth CA,OU=Security,O=Acme,C=DE", ""},
	{"CN=Password Vault Issuing CA 2,O=Acme", "CN=Password «redacted» «redacted» «redacted» «redacted»"},
	{"CN=Community Hospital Root CA,O=Community Hospital", ""},
	{"CN=Acme Secret Santa CA,O=Acme", "CN=Acme Secret «redacted» «redacted»"},
	{"CN=Let's Encrypt R3,O=Let's Encrypt,C=US", ""},
	{"CN=Yubico PIV Root CA Serial 263751", ""},
	{"CN=HashiCorp Vault PKI Intermediate,OU=Secrets,O=Acme", ""},
	{"CN=Pass Through CA,O=Acme", "CN=Pass «redacted» «redacted»"},
	{"CN=Sec Ops Root CA,O=Acme", "CN=Sec «redacted» «redacted» «redacted»"},
	{"Rack 4 leaf", ""},
	{"Comm Room Switch 4", ""},
	{"Key West core 1", "Key «redacted» «redacted» «redacted»"},
	{"Building K floor 2", ""},
	{"Site P rack 4", ""},
	{"Site C switch 2", ""},
	{"Pass 2 repeater", "Pass «redacted» «redacted»"},
	{"Community Center sw1", ""},
	{"Security Gate 3", ""},
	{"Token Ring bridge 1", "Token «redacted» «redacted» «redacted»"},
	{"Auth server switch", ""},
	{"Secret Lab leaf 2", "Secret «redacted» «redacted» «redacted»"},
	{"core switch key site", "core switch key «redacted»"},
	{"Hash House leaf 1", ""},
	{"K Street switch 1", ""},
	{"Store 12 key cutting counter", "Store 12 key «redacted» «redacted»"},
	{"Encryption lab sw1", ""},
	{"Server room 2", ""},
	{"MD5 rack", ""},
	{"Cisco IOS XR", ""},
	{"Juniper Junos", ""},
	{"Arista EOS", ""},
	{"Palo Alto PAN-OS", ""},
	{"F5 BIG-IP", ""},
	{"Key Telephone System 4", "Key «redacted» «redacted» «redacted»"},
	{"Pass-through 10G", ""},
	{"Network Operators", ""},
	{"Key Account Managers", "Key «redacted» «redacted»"},
	{"Secret Server Admins", "Secret «redacted» «redacted»"},
	{"Password Reset Team", "Password «redacted» «redacted»"},
	{"Community Support", ""},
	{"Token Admins", "Token «redacted»"},
	{"Privileged Access Management", ""},
	{"CN=Key Users,OU=Groups,DC=corp,DC=example", "CN=Key «redacted»"},
	{"CN=netops,OU=Groups,DC=corp,DC=example", ""},
	{"cn=secret-readers,ou=groups,dc=corp,dc=example", ""},
	{`CORP\Key Admins`, ""},
	{"spiffe://corp.example/ns/key/sa/ox", "spiffe://corp.example/ns/key/«redacted»"},
	{"system:serviceaccount:key-mgmt:oxidized", ""},
	{"system:serviceaccount:secrets:reader", ""},
	{"system:serviceaccount:password:sync", "system:serviceaccount:password:«redacted»"},
	{"user:alice@example.com", ""},
	{"10.0.0.0/8", ""},
	{"2001:db8:a::1", ""},
	{"site/a", ""},
	{"key/site-a", "key/«redacted»"},
	{"keys/lab", ""},
	{"k/1", ""},
	{"community/east", ""},
}

func TestWhatIsPrintedOfAnOrdinaryName(t *testing.T) {
	for _, c := range ordinaryNames {
		want := c.shown
		if want == "" {
			want = c.name
		}
		if got := HideSecrets(c.name); got != want {
			t.Errorf("%s\n\tprints %s\n\twant   %s", c.name, got, want)
		}
		// The writer, and a policy's line, print a name as Name made it.
		line := "port49d: device " + Name(c.name) + " is refused\n"
		var out bytes.Buffer
		w := NewLineRedactor(&out, AllRedactions, &FileSecrets{})
		if _, err := w.Write([]byte(RedactQuoted(AllRedactions(), line))); err != nil || out.String() != line {
			t.Errorf("%v: the line\n\t%s\tis written\n\t%s", err, line, out.String())
		}
	}
}

// A short keyword is one in a device's command, and a quoted command is not a name.
func TestAQuotedCommandKeepsItsShortKeywords(t *testing.T) {
	secret := testSecret(t)
	for _, command := range []string{"k " + secret, "username bob sec 0 " + secret, "username bob p " + secret} {
		if got := RedactQuoted(AllRedactions(), `rule "`+command+`"`); strings.Contains(got, secret) {
			t.Errorf("%s", strings.ReplaceAll(got, secret, "<SECRET>"))
		}
		if got, _ := Redact(AllRedactions(), strings.Fields(command)); strings.Contains(strings.Join(got, " "), secret) {
			t.Errorf("a record's command: %s", strings.ReplaceAll(strings.Join(got, " "), secret, "<SECRET>"))
		}
	}
}

// randomAddress is a random IPv6 address, half of them with short groups, as a site's plan has, in one of the forms
// an address is written.
func randomAddress(r *rand.Rand) string {
	var b [16]byte
	for i := range b {
		b[i] = byte(r.IntN(256))
	}
	if r.IntN(2) == 0 {
		b[0], b[1], b[2], b[3] = 0x20, 0x01, 0x0d, 0xb8
		for i := 4; i < 16; i += 2 {
			b[i], b[i+1] = 0, byte(r.IntN(16))
		}
	}
	a := netip.AddrFrom16(b)
	switch r.IntN(4) {
	case 0:
		return netip.PrefixFrom(a, r.IntN(129)).String()
	case 1:
		return netip.AddrPortFrom(a, uint16(r.IntN(65536))).String()
	case 2:
		return strings.ToUpper(a.String())
	}
	return a.String()
}

func TestAnAddressIsNeverRedacted(t *testing.T) {
	r := rand.New(rand.NewPCG(49, 9887))
	sentences := []string{"%s", "leaf at %s in rack 4", "from %s, then (%s)", "site/%s", "addr=%s moved", "%s."}
	bad := 0
	for range 20000 {
		a := randomAddress(r)
		for _, s := range sentences {
			text := strings.ReplaceAll(s, "%s", a)
			var out bytes.Buffer
			line := fmt.Sprintf("port49d: device %q at %s moved\n", text, a)
			if _, err := NewLineRedactor(&out, AllRedactions, &FileSecrets{}).Write([]byte(line)); err != nil {
				t.Fatal(err)
			}
			if got := HideSecrets(text); got != text || out.String() != line {
				if bad++; bad < 10 {
					t.Errorf("%s prints %s, and in a line %s", text, got, out.String())
				}
			}
		}
	}
	if bad > 0 {
		t.Errorf("%d changed", bad)
	}
	// One after a keyword stays too, and what follows it is still hidden.
	secret := testSecret(t)
	for _, text := range []string{"password 2001:db8:a::1 %s", "password=10.0.0.1 %s", "snmp-server host 10.0.0.1:162 community %s"} {
		got := HideSecrets(fmt.Sprintf(text, secret))
		if strings.Contains(got, secret) || !(strings.Contains(got, "2001:db8:a::1") || strings.Contains(got, "10.0.0.1")) {
			t.Errorf("%s: %s", text, strings.ReplaceAll(got, secret, "<SECRET>"))
		}
	}
	if got := HideSecrets("fe80::1%password=" + secret); strings.Contains(got, secret) {
		t.Errorf("a zone: %s", strings.ReplaceAll(got, secret, "<SECRET>"))
	}
}

// A value is replaced only where it stands as a word of its own.
func TestAFilesValueIsReplacedOnlyAtWordBoundaries(t *testing.T) {
	values := &FileSecrets{}
	values.Add([]string{"key k"})
	for in, want := range map[string]string{
		"key key-7 version 2\n":    "key key-7 version 2\n",
		"monkey k\n":               "monkey k\n",
		"the key k, version 2\n":   "the key «redacted», version 2\n",
		"file …key k7 and key k\n": "file …key k7 and key «redacted»\n",
	} {
		var out bytes.Buffer
		if _, err := NewLineRedactor(&out, AllRedactions, values).Write([]byte(in)); err != nil || out.String() != want {
			t.Errorf("%v: %q is written %q, want %q", err, in, out.String(), want)
		}
	}
}
