//go:build linux

package port49d

import (
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/plainwords"
)

// Each mistake refuses a start of port49d in one line that names the key or the file (names), says what to do
// (fix), and uses none of the design's shorthand. internal/config's table holds the mistakes the config
// loader finds.
func TestStartRefusalsAreInPlainWords(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	busy := taken.Addr().String()
	write := func(t *testing.T, path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(t *testing.T, path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	for _, tc := range []struct {
		name   string
		break_ func(t *testing.T, d *driftTree) (names string)
		fix    string
	}{
		{"listen in use", func(t *testing.T, d *driftTree) string {
			d.setConfig(t, func(s string) string {
				return strings.Replace(s, `listen: "127.0.0.1:0"`, `listen: "`+busy+`"`, 1)
			})
			return "listen " + busy + " could not be opened, and port49d cannot run without it"
		}, "It may be the TACACS+ server your devices use now, so check before you stop it"},
		{"metrics_listen in use", func(t *testing.T, d *driftTree) string {
			d.setConfig(t, func(s string) string {
				return strings.Replace(s, `metrics_listen: "127.0.0.1:0"`, `metrics_listen: "`+busy+`"`, 1)
			})
			return "metrics_listen " + busy + " could not be opened, and port49d cannot run without it"
		}, "set metrics_listen to a free port"},
		{"a listen with no port", func(t *testing.T, d *driftTree) string {
			d.setConfig(t, func(s string) string {
				return strings.Replace(s, "\nlisten: \"127.0.0.1:0\"", "\nlisten: \"127.0.0.1\"", 1)
			})
			return "listen 127.0.0.1 could not be opened"
		}, "write listen as host:port"},
		{"no keys block", func(t *testing.T, d *driftTree) string {
			d.setPolicy(t, func(s string) string { return s[:strings.Index(s, "keys:")] })
			return d.b.PolicyFile + ": the policy declares no keys: block"
		}, "add one beside key_groups"},
		{"a key outside key_secret_refs", func(t *testing.T, d *driftTree) string {
			d.setPolicy(t, func(s string) string { return strings.ReplaceAll(s, "file:"+d.keyFile, "file:/etc/elsewhere") })
			return "file:/etc/elsewhere is outside key_secret_refs"
		}, "correct the path in the policy if the key file is already in"},
		{"every device's key undefined", func(t *testing.T, d *driftTree) string {
			d.setPolicy(t, func(s string) string { return strings.Replace(s, "\n  k:\n", "\n  other:\n", 1) })
			return "the policy admits none of the 1 device(s) in the inventory"
		}, "check key_groups and the key sets"},
		{"a policy key misspelled", func(t *testing.T, d *driftTree) string {
			d.setPolicy(t, func(s string) string { return s + "gratns: []\n" })
			return d.b.PolicyFile + ": line "
		}, "check the key's spelling and indentation"},
		{"two certificates in client_ca_file", func(t *testing.T, d *driftTree) string {
			ca := read(t, d.b.ClientCAFile)
			write(t, d.b.ClientCAFile, ca+ca)
			return d.b.ClientCAFile + " holds 2 certificates"
		}, "keep only the CA certificate that signs the certificates checked against this file"},
		{"no certificate in client_ca_file", func(t *testing.T, d *driftTree) string {
			write(t, d.b.ClientCAFile, "x\n")
			return d.b.ClientCAFile + " holds no PEM certificate"
		}, "put there the one CA certificate"},
		{"the broker's certificate and key swapped", func(t *testing.T, d *driftTree) string {
			write(t, d.b.TLSCertFile, read(t, d.b.TLSKeyFile))
			return d.b.TLSCertFile + " must hold a PEM certificate"
		}, "check that the certificate and key paths are not swapped"},
		{"the TLS listener's key from another pair", func(t *testing.T, d *driftTree) string {
			write(t, d.p.keyFile, read(t, writeDevicePKI(t).keyFile))
			return "tls_listener.cert_file"
		}, "put a certificate and key that belong together in place"},
		{"a damaged revocations file", func(t *testing.T, d *driftTree) string {
			write(t, d.b.RevocationsFile, "junk")
			return "broker.revocations_file " + d.b.RevocationsFile
		}, "everyone revoked so far can log in again: do it only if there is no backup"},
		{"no directory for the spool", func(t *testing.T, d *driftTree) string {
			d.setConfig(t, func(s string) string {
				return regexp.MustCompile(`spool_path: (\S+)}`).ReplaceAllString(s, "spool_path: /nonexistent-p49-dir/acct.jsonl}")
			})
			return "accounting.spool_path /nonexistent-p49-dir/acct.jsonl cannot be written"
		}, "it and the file must be writable by the user port49d runs as (this process runs as uid "},
		{"no certificate in the TLS listener's cert_file", func(t *testing.T, d *driftTree) string {
			write(t, d.p.certFile, "x\n")
			return d.p.certFile + " must hold a PEM certificate"
		}, "check that the certificate and key paths are not swapped"},
		{"a missing config file", func(t *testing.T, d *driftTree) string {
			d.cfgPath = filepath.Join(filepath.Dir(d.cfgPath), "none.yaml")
			return "the config file cannot be read: open " + d.cfgPath
		}, "name another with --config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDriftTree(t)
			names := tc.break_(t, d)
			out, err := runExpectingRefusal(t, d.cfgPath)
			if err == nil {
				t.Fatalf("not refused:\n%s", out)
			}
			got := err.Error()
			if !strings.Contains(got, names) || !strings.Contains(got, tc.fix) || strings.Contains(got, "\n") {
				t.Errorf("got  %s\nwant one line with %q and %q", got, names, tc.fix)
			}
			if words := plainwords.Find(got); len(words) > 0 {
				t.Errorf("%s\nsays %q; use the plain words in docs/docs-style.md", got, words)
			}
		})
	}
}
