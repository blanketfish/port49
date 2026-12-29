package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// tlsBase writes a no-broker port49d.yaml with one TLS device, the files a
// tls_listener names (contents unread by Load), and block appended.
func tlsBase(t *testing.T, top, block string) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"srv.crt", "srv.key", "ca.pem", "inter.pem"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inv := filepath.Join(dir, "inventory.yaml")
	if err := os.WriteFile(inv, []byte("devices:\n  - {name: tls-1, platform: arista_eos, addresses: [10.0.0.9], transport: tls}\n"),
		0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("T_ENC", "33333333333333333333333333333333")
	lab := "keys: {}\n" // no policy: and no keys: would mean the default policy
	if strings.Contains(block, "policy_file:") || strings.Contains(top, "policy_file:") {
		lab = ""
	}
	body := top + lab + "metrics_listen: 127.0.0.1:0\ninventory_file: " + inv + "\n" +
		"encryption:\n  current: {id: v1, secret_ref: env:T_ENC}\naccounting: {spool_path: " + filepath.Join(dir, "acct.jsonl") + "}\n" +
		strings.ReplaceAll(block, "DIR", dir)
	p := filepath.Join(dir, "port49d.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const tlsMinimal = `tls_listener:
  cert_file: DIR/srv.crt
  key_file: DIR/srv.key
  client_ca_file: DIR/ca.pem
  certificate_status: {disabled: true}
`

func TestTLSListenerDefaults(t *testing.T) {
	c, err := Load(tlsBase(t, "listen: 127.0.0.1:0\n", tlsMinimal))
	if err != nil {
		t.Fatal(err)
	}
	tl := c.TLSListener
	if tl == nil || tl.Listen != ":300" || tl.HandshakeTimeout != 10*time.Second || tl.SessionTicketLifetime != 0 ||
		tl.ExpiryWarningFraction != 0.33 || tl.ReloadInterval != time.Minute {
		t.Fatalf("defaults: %+v", tl)
	}
	off, err := Load(tlsBase(t, "listen: 127.0.0.1:0\n", tlsMinimal+"  expiry_warning_fraction: 0\n"))
	if err != nil || off.TLSListener.ExpiryWarningFraction != 0 {
		t.Fatalf("an explicit 0 is off, not the default: %v %+v", err, off.TLSListener)
	}
	if got := tl.DeviceIdentity.Match; len(got) != 2 || got[0] != "dns_name" || got[1] != "ip_address" {
		t.Fatalf("match default: %v", got)
	}
}

func TestListenNone(t *testing.T) {
	c, err := Load(tlsBase(t, "listen: none\n", tlsMinimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "" {
		t.Fatalf("listen: none is the empty Listen, got %q", c.Listen)
	}
	if _, err := Load(tlsBase(t, "listen: none\n", "")); err == nil ||
		!strings.Contains(err.Error(), "serves no TACACS+ listener") {
		t.Fatalf("neither listener: %v", err)
	}
}

func TestTLSListenerRefusals(t *testing.T) {
	for name, c := range map[string]struct{ top, block, want string }{
		"same bind": {"listen: 0.0.0.0:300\n", tlsMinimal, "same address as listen"},
		"wildcard against a host": {"listen: \":300\"\n",
			strings.Replace(tlsMinimal, "tls_listener:\n", "tls_listener:\n  listen: 10.0.0.1:300\n", 1), "same address as listen"},
		"no cert_file": {"", strings.Replace(tlsMinimal, "  cert_file: DIR/srv.crt\n", "", 1), "tls_listener.cert_file is required"},
		"no client_ca_file": {"", strings.Replace(tlsMinimal, "  client_ca_file: DIR/ca.pem\n", "", 1),
			"tls_listener.client_ca_file is required"},
		"no certificate_status": {"", strings.Replace(tlsMinimal, "  certificate_status: {disabled: true}\n", "", 1),
			"tls_listener.certificate_status is required"},
		"unknown match": {"", tlsMinimal + "  device_identity: {match: [common_name]}\n", "dns_name or ip_address"},
		"empty match":   {"", tlsMinimal + "  device_identity: {match: []}\n", "dns_name or ip_address"},
		"suffix without dns_name": {"", tlsMinimal + "  device_identity: {match: [ip_address], dns_suffixes: [example.net]}\n",
			"dns_suffixes needs dns_name"},
		"wildcard suffix":      {"", tlsMinimal + "  device_identity: {dns_suffixes: [\"*.example.net\"]}\n", "not a DNS suffix"},
		"wildcard server name": {"", tlsMinimal + "  server_names: [\"*.example.net\"]\n", "not a server name"},
		"handshake too long":   {"", tlsMinimal + "  handshake_timeout: 1m\n", "between 1s and 30s"},
		"tickets too long":     {"", tlsMinimal + "  session_ticket_lifetime: 2h\n", "between 0s and 1h"},
		"reload too fast":      {"", tlsMinimal + "  reload_interval: 1s\n", "between 10s and 1h"},
		"a fraction of 1":      {"", tlsMinimal + "  expiry_warning_fraction: 1\n", "at least 0 and below 1"},
		"no key_file":          {"", strings.Replace(tlsMinimal, "  key_file: DIR/srv.key\n", "", 1), "tls_listener.key_file is required"},
		"a NaN fraction":       {"", tlsMinimal + "  expiry_warning_fraction: .nan\n", "at least 0 and below 1"},
		"an empty block":       {"", "tls_listener:\n", "tls_listener is empty"},
		"relative state_dir": {"", strings.Replace(tlsMinimal, "certificate_status: {disabled: true}",
			"certificate_status: {crls: [{name: issuing, file: DIR/ca.pem, issuer_file: DIR/ca.pem}]}", 1) +
			"  state_dir: rel/dir\n", "tls_listener.state_dir must be absolute"},
		"crls without state_dir": {"", strings.Replace(tlsMinimal, "certificate_status: {disabled: true}",
			"certificate_status: {crls: [{name: issuing, file: DIR/ca.pem, issuer_file: DIR/ca.pem}]}", 1),
			"tls_listener.state_dir is required"},
	} {
		top := c.top
		if top == "" {
			top = "listen: 127.0.0.1:0\n"
		}
		if _, err := Load(tlsBase(t, top, c.block)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestTLSListenerStatusIsTheBrokersShape(t *testing.T) {
	block := strings.Replace(tlsMinimal, "certificate_status: {disabled: true}",
		"certificate_status: {crls: [{name: issuing, url: \"http://crl.example.net/i.crl\", issuer_file: DIR/ca.pem}]}", 1) +
		"  state_dir: DIR\n"
	c, err := Load(tlsBase(t, "listen: 127.0.0.1:0\n", block))
	if err != nil {
		t.Fatal(err)
	}
	cs := c.TLSListener.CertificateStatus
	if cs.OnUnavailable != "refuse" || cs.RefreshInterval != 10*time.Minute {
		t.Fatalf("the broker's defaults apply: %+v", cs)
	}
	// Its lists are kept in a subdirectory of their own, so a state_dir the
	// broker's checker also uses never holds one crl-issuing.der for both.
	if got, want := TLSListenerStateDir(c.TLSListener), filepath.Join(filepath.Dir(c.TLSListener.CertFile), "tls_listener"); got != want {
		t.Fatalf("TLSListenerStateDir: %s, want %s", got, want)
	}
	bad := strings.Replace(tlsMinimal, "certificate_status: {disabled: true}",
		"certificate_status: {crls: [{name: issuing, url: \"http://crl.example.net/i.crl\", issuer_file: DIR/ca.pem}], "+
			"on_unavailable: maybe}", 1) + "  state_dir: DIR\n"
	if _, err := Load(tlsBase(t, "listen: 127.0.0.1:0\n", bad)); err == nil ||
		!strings.Contains(err.Error(), "tls_listener.certificate_status.on_unavailable must be refuse or allow") {
		t.Fatalf("on_unavailable: %v", err)
	}
}

func TestTheBrokerRefusesATLSListener(t *testing.T) {
	p := filepath.Join(t.TempDir(), "port49-broker.yaml")
	if err := os.WriteFile(p, []byte("tls_listener:\n  cert_file: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// brokerRefusals runs right after the decode, before any required key
	// is asked for.
	_, err := LoadBroker(p)
	if err == nil || !strings.Contains(err.Error(), "tls_listener does not belong in port49-broker.yaml, so remove it") {
		t.Fatalf("port49-broker.yaml with tls_listener: %v", err)
	}
}

// tlsInventory replaces the inventory tlsBase wrote.
func tlsInventory(t *testing.T, cfgPath, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(filepath.Dir(cfgPath), "inventory.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTLSNamesEqualUnderCaseFoldingAreRefusedNotFatal(t *testing.T) {
	p := tlsBase(t, "listen: 127.0.0.1:0\n", tlsMinimal)
	tlsInventory(t, p, "devices:\n"+
		"  - {name: leaf-01, platform: arista_eos, addresses: [10.0.0.1], transport: tls}\n"+
		"  - {name: LEAF-01, platform: arista_eos, addresses: [10.0.0.2], transport: tls}\n"+
		"  - {name: leaf-02, platform: arista_eos, addresses: [10.0.0.3], transport: tls}\n")
	c, err := Load(p)
	if err != nil {
		t.Fatalf("a clash refuses the two devices, never the load: %v", err)
	}
	for _, a := range []string{"10.0.0.1", "10.0.0.2"} {
		if _, ok := c.Admission.Lookup(netip.MustParseAddr(a)); ok {
			t.Errorf("%s is admitted", a)
		}
	}
	if r, ok := c.Admission.Lookup(netip.MustParseAddr("10.0.0.3")); !ok || r.Refused != "" {
		t.Errorf("leaf-02 was refused with them: %+v", r)
	}
	notices := strings.Join(c.Notices, "\n")
	for _, want := range []string{"leaf-01", "LEAF-01", "tls_name_clash"} {
		if !strings.Contains(notices, want) {
			t.Errorf("the start notices do not name %q: %q", want, notices)
		}
	}
}

func TestTLSListenerNamesAreLowerCasedAndTrimmed(t *testing.T) {
	block := tlsMinimal + "  device_identity: {dns_suffixes: [\"Example.NET.\"]}\n  server_names: [\"Srv.Example.NET.\"]\n"
	c, err := Load(tlsBase(t, "listen: 127.0.0.1:0\n", block))
	if err != nil {
		t.Fatal(err)
	}
	tl := c.TLSListener
	if len(tl.DeviceIdentity.DNSSuffixes) != 1 || tl.DeviceIdentity.DNSSuffixes[0] != "example.net" ||
		len(tl.ServerNames) != 1 || tl.ServerNames[0] != "srv.example.net" {
		t.Fatalf("suffixes %v, server names %v", tl.DeviceIdentity.DNSSuffixes, tl.ServerNames)
	}
}

// An IP address is a server name too (decision 50 ruling 10): Junos sends
// the address it was configured with as SNI. It is stored canonical, so an
// address SNI matches it by address whatever the spelling.
func TestTLSListenerServerNamesTakeIPAddresses(t *testing.T) {
	block := tlsMinimal + "  server_names: [\"2001:db8::1\", \"2001:0DB8::1\", \"::ffff:192.0.2.1\", \"192.0.2.7\", " +
		"a.1b, 10.example, host-1]\n"
	c, err := Load(tlsBase(t, "listen: 127.0.0.1:0\n", block))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"2001:db8::1", "2001:db8::1", "192.0.2.1", "192.0.2.7", "a.1b", "10.example", "host-1"}
	if got := c.TLSListener.ServerNames; strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("server names %q, want %q", got, want)
	}
}

func TestTLSListenerServerNamesRefuseWhatNoSNICanMatch(t *testing.T) {
	for name, entry := range map[string]string{
		"a zone":          "fe80::1%eth0",
		"a bracketed one": "[2001:db8::1]",
	} {
		block := tlsMinimal + "  server_names: [tacacs.example.net, \"" + entry + "\"]\n"
		if _, err := Load(tlsBase(t, "listen: 127.0.0.1:0\n", block)); err == nil ||
			!strings.Contains(err.Error(), "server_names[1]") {
			t.Errorf("%s (%s): %v", name, entry, err)
		}
	}
}

// An entry whose last label is all digits and that is no address is a
// mistyped address (RFC 1123 allows no all-numeric top label): refused at
// load, naming the entry and the form, never stored as a name that could
// not match (decision 50 ruling 10; pre-flight I6, R-M6).
func TestTLSListenerNumericServerNamesAreRefused(t *testing.T) {
	for _, entry := range []string{"010.0.0.1", "1.2.3", "192.0.2.256", "1.2.3.4.5", "0x7f.0.0.1", "4711"} {
		t.Run(entry, func(t *testing.T) {
			block := tlsMinimal + "  server_names: [tacacs.example.net, \"" + entry + "\"]\n"
			_, err := Load(tlsBase(t, "listen: 127.0.0.1:0\n", block))
			if err == nil {
				t.Fatal("loaded")
			}
			for _, want := range []string{`tls_listener.server_names[1] "` + entry + `"`,
				"looks like an IP address but is not one in canonical form",
				"four decimal octets with no leading zeros (192.0.2.1)", "RFC 5952 text (2001:db8::1)"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the error does not say %q: %v", want, err)
				}
			}
		})
	}
}

func TestTLSListenerKeptListsAreNoOtherFile(t *testing.T) {
	block := strings.Replace(tlsMinimal, "certificate_status: {disabled: true}",
		"certificate_status: {crls: [{name: issuing, file: DIR/ca.pem, issuer_file: DIR/ca.pem}]}", 1) + "  state_dir: DIR\n"
	p := tlsBase(t, "listen: 127.0.0.1:0\n", strings.Replace(block, "cert_file: DIR/srv.crt",
		"cert_file: DIR/tls_listener/crl-issuing.der", 1))
	dir := filepath.Dir(p)
	if err := os.MkdirAll(filepath.Join(dir, "tls_listener"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls_listener", "crl-issuing.der"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "would be tls_listener.cert_file") {
		t.Fatalf("a kept list over cert_file: %v", err)
	}
}

func TestTLSListenerAndBrokerKeepListsApart(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"srv.crt", "srv.key", "ca.pem"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tlsBlock := "tls_listener:\n  cert_file: " + dir + "/srv.crt\n  key_file: " + dir + "/srv.key\n  client_ca_file: " + dir +
		"/ca.pem\n  state_dir: " + dir + "\n  certificate_status: {crls: [{name: issuing, file: " + dir +
		"/ca.pem, issuer_file: " + dir + "/ca.pem}]}\n"
	broker := func(revocations string) string {
		return strings.Replace(withStatus("  certificate_status: {crls: [{name: issuing, file: /a.crl, issuer_file: /a.pem}]}\n"),
			"/var/lib/port49/revocations.json", revocations, 1)
	}
	// The broker's lists sit beside its revocations file: <dir>/tls_listener is the TLS listener's too.
	if _, err := loadWith(t, broker(dir+"/tls_listener/revocations.json")+tlsBlock); err == nil ||
		!strings.Contains(err.Error(), "two checkers would write one crl-<name>.der") {
		t.Fatalf("one directory for both: %v", err)
	}
	if _, err := loadWith(t, broker(dir+"/revocations.json")+tlsBlock); err != nil {
		t.Fatalf("separate directories: %v", err)
	}
}

func TestTheBrokerRefusesAnEmptyTLSListenerAsPort49ds(t *testing.T) {
	p := filepath.Join(t.TempDir(), "port49-broker.yaml")
	if err := os.WriteFile(p, []byte("tls_listener:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBroker(p); err == nil || !strings.Contains(err.Error(), "tls_listener does not belong in port49-broker.yaml, so remove it") {
		t.Fatalf("empty tls_listener in the broker file: %v", err)
	}
}
