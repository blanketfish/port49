//go:build linux

package directory

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

// CheckCredentials says what LoadCredentials says for the faults it checks, and hands a simple bind's
// reference to check, whose error comes back unchanged.
func TestCheckCredentialsSaysWhatLoadCredentialsSays(t *testing.T) {
	dir := t.TempDir()
	kt := writeKeytab(t, dir)
	krb := filepath.Join(dir, "krb5.conf")
	if err := os.WriteFile(krb, []byte(krb5conf("127.0.0.1:88")), 0o644); err != nil {
		t.Fatal(err)
	}
	badKrb := filepath.Join(dir, "bad.conf")
	if err := os.WriteFile(badKrb, []byte("[libdefaults\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pki := t.TempDir()
	if err := os.Chmod(pki, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := testpki.WriteLab(pki, "alice@example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(pki, testpki.LabClientCert), filepath.Join(pki, testpki.LabClientKey)
	noKDC := filepath.Join(dir, "nokdc.conf")
	if err := os.WriteFile(noKDC, []byte("[libdefaults]\n default_realm = CORP.EXAMPLE.COM\n"+
		"[realms]\n CORP.EXAMPLE.COM = {\n }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(dir, "gone")
	wide := writeKeytab(t, t.TempDir())
	if err := os.Chmod(wide, 0o644); err != nil {
		t.Fatal(err)
	}
	const principal = "port49$@CORP.EXAMPLE.COM"
	for name, b := range map[string]Bind{
		"external":                {Mechanism: "external", TLSCertFile: cert, TLSKeyFile: key},
		"external, missing key":   {Mechanism: "external", TLSCertFile: cert, TLSKeyFile: gone},
		"external, missing cert":  {Mechanism: "external", TLSCertFile: gone, TLSKeyFile: key},
		"gssapi":                  {Mechanism: "gssapi", KeytabFile: kt, Principal: principal, KRB5Conf: krb},
		"gssapi, missing keytab":  {Mechanism: "gssapi", KeytabFile: gone, Principal: principal, KRB5Conf: krb},
		"gssapi, wide keytab":     {Mechanism: "gssapi", KeytabFile: wide, Principal: principal, KRB5Conf: krb},
		"gssapi, missing krb5":    {Mechanism: "gssapi", KeytabFile: kt, Principal: principal, KRB5Conf: gone},
		"gssapi, unparsable krb5": {Mechanism: "gssapi", KeytabFile: kt, Principal: principal, KRB5Conf: badKrb},
		"gssapi, no KDC":          {Mechanism: "gssapi", KeytabFile: kt, Principal: principal, KRB5Conf: noKDC},
		"gssapi, no realm":        {Mechanism: "gssapi", KeytabFile: kt, Principal: "port49$", KRB5Conf: krb},
		"unknown mechanism":       {Mechanism: "ntlm"},
	} {
		_, lerr := LoadCredentials(b, nil)
		cerr := CheckCredentials(b, func(string) error { t.Errorf("%s: check called", name); return nil })
		if fmt.Sprint(lerr) != fmt.Sprint(cerr) {
			t.Errorf("%s: LoadCredentials %v, CheckCredentials %v", name, lerr, cerr)
		}
	}
	boom := errors.New("the reference is refused")
	var got string
	err := CheckCredentials(Bind{Mechanism: "simple", PasswordRef: "env:P"}, func(ref string) error { got = ref; return boom })
	if err != boom || got != "env:P" {
		t.Fatalf("simple: %v, ref %q", err, got)
	}
	if err := CheckCredentials(Bind{Mechanism: "simple", PasswordRef: "env:P"}, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
}
