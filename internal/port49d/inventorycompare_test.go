package port49d

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/edkey"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/termstyle"
	"github.com/blanketfish/port49/internal/testpki"
)

const comparePolicy = `
platform_set: 1.0.0
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, identity: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
keys:
  lab_key:
    current: {version: 1, secret_ref: env:COMPARE_LAB_KEY}
  prod_key:
    current: {version: 1, secret_ref: env:COMPARE_PROD_KEY}
key_groups:
  - {match: {cidr: 10.0.0.0/8}, key_ref: lab_key}
  - {match: {cidr: 192.168.0.0/16}, key_ref: prod_key}
`

// secretWord is what the key environment variables hold: no output may carry it.
const secretWord = "compare-secret-never-printed"

// devices is an inventory's body: one line for each name, platform and address.
func cmpDevices(lines ...string) string { return "devices:\n" + strings.Join(lines, "") }

func cmpDev(name, platform, addr string) string {
	return fmt.Sprintf("  - {name: %s, platform: %s, addresses: [%s]}\n", name, platform, addr)
}

func cmpPinned(name, platform, addr, extra string) string {
	return fmt.Sprintf("  - {name: %s, platform: %s, addresses: [%s], %s}\n", name, platform, addr, extra)
}

// cmpFixture is a port49d host and an inventory service in the one process.
type cmpFixture struct {
	t                    *testing.T
	dir, cfg, inv, state string
	url, ca, cert, key   string
	pub                  string
	src, svcPolicy       string
	syncer               *inventory.Syncer
	priv                 ed25519.PrivateKey
}

// newCmpFixture is a port49d.yaml that reads inventory_file (current), and a service that publishes next.
func newCmpFixture(t *testing.T, current, next string, readers bool) *cmpFixture {
	t.Helper()
	t.Setenv("COMPARE_LAB_KEY", secretWord)
	t.Setenv("COMPARE_PROD_KEY", secretWord)
	t.Setenv("COMPARE_ENC", "33333333333333333333333333333333")
	f := &cmpFixture{t: t, dir: safeDir(t)}
	pki := filepath.Join(f.dir, "pki")
	if err := testpki.WriteInventoryLab(pki, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.ca, f.cert, f.key = filepath.Join(pki, testpki.InvCA), filepath.Join(pki, testpki.InvDaemonCert), filepath.Join(pki, testpki.InvDaemonKey)
	var err error
	_, f.priv, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, pubPEM, err := edkey.EncodeEd25519(f.priv)
	if err != nil {
		t.Fatal(err)
	}
	f.pub = filepath.Join(f.dir, "signing.pub")
	f.write(f.pub, string(pubPEM), 0o644)
	f.write(filepath.Join(f.dir, "policy.yaml"), comparePolicy, 0o600)
	f.inv = filepath.Join(f.dir, "inventory.yaml")
	f.write(f.inv, current, 0o600)
	f.state = filepath.Join(f.dir, "state")
	if err := os.Mkdir(f.state, 0o700); err != nil {
		t.Fatal(err)
	}

	// The service: its policy is its own, as a real one's is a copy.
	f.write(filepath.Join(f.dir, "svc-policy.yaml"), comparePolicy, 0o600)
	f.src = filepath.Join(f.dir, "source.yaml")
	f.write(f.src, next, 0o644)
	m := inventory.NewMetrics(prometheus.NewRegistry())
	f.syncer = &inventory.Syncer{Sources: []inventory.Source{inventory.FileSource{SourceName: "lab_file", Path: f.src}},
		Bounds: map[string]int{}, Default: 100, PolicyFile: filepath.Join(f.dir, "svc-policy.yaml"), Key: f.priv, Metrics: m,
		Now: time.Now, Log: io.Discard, State: inventory.State{Dir: filepath.Join(f.dir, "svc-state"), Keep: 8}}
	api := &inventory.API{Syncer: f.syncer, Now: time.Now, Log: io.Discard, Metrics: m}
	if readers {
		api.Readers = []string{testpki.InvDaemonID}
	}
	scert, cas, err := broker.LoadInventoryTLS(filepath.Join(pki, testpki.InvServerCert), filepath.Join(pki, testpki.InvServerKey),
		f.ca, filepath.Join(pki, testpki.InvSyncerCA))
	if err != nil {
		t.Fatal(err)
	}
	api.CAs = cas
	hs, err := inventory.Server("127.0.0.1:0", scert, cas, api.Handler(), log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(hs.Handler)
	srv.TLS = hs.TLSConfig
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	f.url = srv.URL
	f.publish()
	f.cfg = filepath.Join(f.dir, "port49d.yaml")
	f.write(f.cfg, f.config("inventory_file: "+f.inv+"\n"), 0o600)
	return f
}

func (f *cmpFixture) write(path, body string, mode os.FileMode) {
	f.t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		f.t.Fatal(err)
	}
}

// config is a port49d.yaml with source as the devices' place and its own etcd certificate and CA.
func (f *cmpFixture) config(source string) string {
	return source + "policy: {file: " + filepath.Join(f.dir, "policy.yaml") + "}\n" +
		"encryption: {current: {id: v1, secret_ref: env:COMPARE_ENC}}\n" +
		"accounting: {spool_path: " + filepath.Join(f.dir, "acct.jsonl") + "}\n" +
		"stores:\n  directory:\n    backend: etcd\n    etcd:\n      endpoints: [https://127.0.0.1:2379]\n      ca_file: " + f.ca +
		"\n      daemon: {cert_file: " + f.cert + ", key_file: " + f.key + "}\n"
}

// publish makes the service publish what its source holds now.
func (f *cmpFixture) publish() {
	f.t.Helper()
	if res := f.syncer.Sync(context.Background(), "api"); res.Outcome != "published" && res.Outcome != "unchanged" {
		f.t.Fatalf("the service did not publish: %+v", res)
	}
}

// source is the service's devices from now, published.
func (f *cmpFixture) source(body string) {
	f.t.Helper()
	f.write(f.src, body, 0o644)
	f.publish()
}

// plain is the style of a pipe.
var plain = termstyle.Style{}

// run is `port49d inventory compare` with args, and what it wrote.
func (f *cmpFixture) run(style termstyle.Style, args ...string) (int, string, string) {
	f.t.Helper()
	var out, errOut bytes.Buffer
	env := compareEnv{out: &out, err: &errOut, style: style, now: time.Now}
	all := append([]string{"--config", f.cfg, "--verify-key", f.pub}, args...)
	code := inventoryCompare(all, env)
	return code, out.String(), errOut.String()
}

func (f *cmpFixture) compare(args ...string) (int, string, string) {
	return f.run(plain, append(args, f.url)...)
}

// The same list: nothing would stop, exit 0, nothing written.
func TestCompareSameListExitsZeroAndWritesNothing(t *testing.T) {
	both := cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"), cmpDev("leaf-02", "arista_eos", "10.0.0.2"))
	f := newCmpFixture(t, both, both, true)
	before := cmpTree(t, f.dir)
	code, out, errOut := f.compare()
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	for _, want := range []string{"2 devices", "same", "port49d would accept"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if after := cmpTree(t, f.dir); after != before {
		t.Fatalf("compare changed the host:\n%s\n--\n%s", before, after)
	}
}

// A device the new list leaves out: its logins stop, and the exit says so.
func TestCompareNamesTheDevicesThatLoginsWouldStopOn(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"), cmpDev("leaf-02", "arista_eos", "10.0.0.2"),
		cmpDev("leaf-03", "arista_eos", "10.0.0.3")), cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"),
		cmpDev("leaf-02", "arista_eos", "10.0.0.2")), true)
	code, out, _ := f.compare()
	if code != 3 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{"Logins would stop on 1 device", "leaf-03", "3 devices", "2 devices", "Add the missing devices"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

// Too many devices gone at once is what port49d would refuse, whatever the exit says about logins.
func TestCompareRefusesAListThatDropsTooMuch(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpDev("a", "arista_eos", "10.0.0.1"), cmpDev("b", "arista_eos", "10.0.0.2"),
		cmpDev("c", "arista_eos", "10.0.0.3"), cmpDev("d", "arista_eos", "10.0.0.4")),
		cmpDevices(cmpDev("a", "arista_eos", "10.0.0.1"), cmpDev("b", "arista_eos", "10.0.0.2")), true)
	code, out, _ := f.compare()
	if code != 3 || !strings.Contains(out, "port49d would refuse this list") || !strings.Contains(out, "inventory.max_removed_percent") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

// A device's key, transport, address or platform that would change, and what each does.
func TestCompareSaysWhatEachChangeDoes(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(
		cmpPinned("leaf-01", "arista_eos", "10.0.0.1", "key_ref: prod_key"),
		cmpPinned("leaf-02", "arista_eos", "10.0.0.2", "transport: tls"),
		cmpDev("leaf-03", "arista_eos", "10.0.0.3"),
		cmpDev("leaf-04", "arista_eos", "10.0.0.4")), cmpDevices(
		cmpDev("leaf-01", "arista_eos", "10.0.0.1"),
		cmpDev("leaf-02", "arista_eos", "10.0.0.2"),
		cmpDev("leaf-03", "arista_eos", "10.0.0.33"),
		cmpDev("leaf-04", "cisco_nxos", "10.0.0.4")), true)
	code, out, _ := f.compare("--all")
	if code != 3 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	tk := "TACACS+ " + "key "
	for _, want := range []string{"leaf-01", tk + "prod_key → " + tk + "lab_key", "leaf-02", "tls → " + tk + "lab_key", "leaf-03",
		"address 10.0.0.3 → 10.0.0.33", "leaf-04", "platform arista_eos → cisco_nxos", "can't log in until"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

// New devices are listed with their addresses, and do not stop anything.
func TestCompareListsNewDevices(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1")),
		cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"), cmpDev("leaf-02", "arista_eos", "10.0.0.2")), true)
	code, out, _ := f.compare()
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{"New in the list: 1 device", "leaf-02", "10.0.0.2", "port49d would accept"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

// More changed keys than inventory.max_connection_changes: port49d would refuse, and so the exit is 3.
func TestCompareRefusesWhatPort49dWouldRefuse(t *testing.T) {
	var cur, next []string
	for i := 1; i <= 5; i++ {
		a := fmt.Sprintf("10.0.0.%d", i)
		cur = append(cur, cmpPinned(fmt.Sprintf("sw%d", i), "arista_eos", a, "key_ref: prod_key"))
		next = append(next, cmpDev(fmt.Sprintf("sw%d", i), "arista_eos", a))
	}
	f := newCmpFixture(t, cmpDevices(cur...), cmpDevices(next...), true)
	code, out, _ := f.compare("--all")
	if code != 3 || !strings.Contains(out, "port49d would refuse this list") || !strings.Contains(out, "inventory.max_connection_changes (3)") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	// The limit is port49d.yaml's.
	f.write(f.cfg, f.config("inventory_file: "+f.inv+"\ninventory: {max_connection_changes: 5}\n"), 0o600)
	if code, out, _ := f.compare("--all"); strings.Contains(out, "would refuse this list") {
		t.Fatalf("exit %d: the limit in port49d.yaml is not used\n%s", code, out)
	}
}

// Long lists are cut with a count, and --all prints all.
func TestCompareCutsLongListsUnlessAll(t *testing.T) {
	var next []string
	for i := 1; i <= 30; i++ {
		next = append(next, cmpDev(fmt.Sprintf("new-%02d", i), "arista_eos", fmt.Sprintf("10.1.0.%d", i)))
	}
	f := newCmpFixture(t, cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1")),
		cmpDevices(append(next, cmpDev("leaf-01", "arista_eos", "10.0.0.1"))...), true)
	_, out, _ := f.compare()
	if strings.Contains(out, "new-30") || !strings.Contains(out, "and 10 more") || !strings.Contains(out, "--all") {
		t.Fatalf("not cut:\n%s", out)
	}
	_, out, _ = f.compare("--all")
	if !strings.Contains(out, "new-30") || strings.Contains(out, "and 10 more") {
		t.Fatalf("--all did not print all:\n%s", out)
	}
}

// The signature is always checked: a list signed by another key is refused, and nothing in it is shown.
func TestCompareChecksTheSignature(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1")),
		cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"), cmpDev("leaf-99", "arista_eos", "10.0.0.99")), true)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPub, _ := edkey.EncodeEd25519(other)
	wrong := filepath.Join(f.dir, "other.pub")
	f.write(wrong, string(otherPub), 0o644)
	var out, errOut bytes.Buffer
	code := inventoryCompare([]string{"--config", f.cfg, "--verify-key", wrong, f.url}, compareEnv{out: &out, err: &errOut, style: plain, now: time.Now})
	if code != 1 || !strings.Contains(errOut.String(), "does not match") || !strings.Contains(errOut.String(), "signing.pub") {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errOut.String())
	}
	if strings.Contains(out.String()+errOut.String(), "leaf-99") {
		t.Fatalf("a list that did not verify was shown:\n%s%s", out.String(), errOut.String())
	}
}

// Failures say what is wrong and what to do, and exit 1.
func TestCompareRefusalsSayWhatToDo(t *testing.T) {
	both := cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"))
	t.Run("service not reachable", func(t *testing.T) {
		f := newCmpFixture(t, both, both, true)
		code, _, errOut := f.run(plain, "https://127.0.0.1:1")
		if code != 1 || !strings.Contains(errOut, "can't reach the inventory service") || !strings.Contains(errOut, "port 8445") {
			t.Fatalf("exit %d: %s", code, errOut)
		}
	})
	t.Run("wrong CA", func(t *testing.T) {
		f := newCmpFixture(t, both, both, true)
		pki := filepath.Dir(f.ca)
		other := t.TempDir()
		if err := testpki.WriteInventoryLab(other, time.Now()); err != nil {
			t.Fatal(err)
		}
		f.write(f.cfg, strings.Replace(f.config("inventory_file: "+f.inv+"\n"), f.ca, filepath.Join(other, testpki.InvCA), 1), 0o600)
		_ = pki
		code, _, errOut := f.compare()
		if code != 1 || !strings.Contains(errOut, "not issued by the CA") || !strings.Contains(errOut, filepath.Join(other, testpki.InvCA)) {
			t.Fatalf("exit %d: %s", code, errOut)
		}
	})
	t.Run("certificate not allowed", func(t *testing.T) {
		f := newCmpFixture(t, both, both, false)
		code, _, errOut := f.compare()
		if code != 1 || !strings.Contains(errOut, "does not list this certificate") || !strings.Contains(errOut, "readers") {
			t.Fatalf("exit %d: %s", code, errOut)
		}
	})
	t.Run("no inventory file", func(t *testing.T) {
		f := newCmpFixture(t, both, both, true)
		if err := os.Remove(f.inv); err != nil {
			t.Fatal(err)
		}
		code, _, errOut := f.compare()
		if code != 1 || !strings.Contains(errOut, "inventory file") || !strings.Contains(errOut, f.inv) {
			t.Fatalf("exit %d: %s", code, errOut)
		}
	})
	t.Run("the key file is not ours to read", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads everything")
		}
		f := newCmpFixture(t, both, both, true)
		if err := os.Chmod(f.key, 0); err != nil {
			t.Fatal(err)
		}
		code, _, errOut := f.compare()
		if code != 1 || !strings.Contains(errOut, "sudo port49d inventory compare") || !strings.Contains(errOut, "root or the user port49d runs as") {
			t.Fatalf("exit %d: %s", code, errOut)
		}
	})
	t.Run("no etcd certificate to show", func(t *testing.T) {
		f := newCmpFixture(t, both, both, true)
		f.write(f.cfg, "inventory_file: "+f.inv+"\npolicy: {file: "+filepath.Join(f.dir, "policy.yaml")+"}\n"+
			"encryption: {current: {id: v1, secret_ref: env:COMPARE_ENC}}\naccounting: {spool_path: "+filepath.Join(f.dir, "acct.jsonl")+"}\n", 0o600)
		code, _, errOut := f.compare()
		if code != 1 || !strings.Contains(errOut, "no certificate") || !strings.Contains(errOut, "port49 inventory export") {
			t.Fatalf("exit %d: %s", code, errOut)
		}
	})
	t.Run("no public signing key", func(t *testing.T) {
		f := newCmpFixture(t, both, both, true)
		var out, errOut bytes.Buffer
		l := config.Layout
		l.Etc = filepath.Join(f.dir, "no-etc")
		defer config.UseLayout(l)()
		code := inventoryCompare([]string{"--config", f.cfg, f.url}, compareEnv{out: &out, err: &errOut, style: plain, now: time.Now})
		if code != 1 || !strings.Contains(errOut.String(), "--verify-key") || !strings.Contains(errOut.String(), "inventory-signing.pub") {
			t.Fatalf("exit %d: %s", code, errOut.String())
		}
	})
	t.Run("flags", func(t *testing.T) {
		f := newCmpFixture(t, both, both, true)
		for _, args := range [][]string{{}, {"http://x"}, {"https://a", "https://b"}, {"--nope", f.url}} {
			var out, errOut bytes.Buffer
			if code := inventoryCompare(args, compareEnv{out: &out, err: &errOut, style: plain, now: time.Now}); code != 2 {
				t.Errorf("%v: exit %d: %s", args, code, errOut.String())
			}
		}
	})
}

// With inventory.service in port49d.yaml the list port49d has now is the one it stored, and the output says so.
func TestCompareWithAnInventoryServiceUsesTheListPort49dHas(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1")),
		cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"), cmpDev("leaf-02", "arista_eos", "10.0.0.2")), true)
	// What port49d stored the last time it took a list: the service's first one.
	f.source(cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"), cmpDev("leaf-02", "arista_eos", "10.0.0.2"), cmpDev("leaf-03", "arista_eos", "10.0.0.3")))
	c, err := inventory.NewClient(f.url, f.ca, f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, _, err := c.Bundle(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	f.write(filepath.Join(f.state, "bundle.json"), string(raw), 0o600)
	f.source(cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"), cmpDev("leaf-02", "arista_eos", "10.0.0.2")))
	f.write(f.cfg, f.config("inventory:\n  service:\n    url: "+f.url+"\n    ca_file: "+f.ca+"\n    tls_cert_file: "+f.cert+
		"\n    tls_key_file: "+f.key+"\n    verify_key_files: ["+f.pub+"]\n    state_dir: "+f.state+"\n"), 0o600)
	code, out, errOut := f.compare()
	if code != 3 || !strings.Contains(out, "already takes its devices from the inventory service") ||
		!strings.Contains(out, "leaf-03") || !strings.Contains(out, "Logins would stop") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	// With nothing stored there is nothing to compare with, and the output says what to do.
	if err := os.Remove(filepath.Join(f.state, "bundle.json")); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = f.compare()
	if code != 1 || !strings.Contains(errOut, "has not stored a list") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

// --json is for a script: snake_case keys, no colour, and the same exit code.
func TestCompareJSON(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"), cmpDev("leaf-02", "arista_eos", "10.0.0.2")),
		cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"), cmpDev("leaf-09", "arista_eos", "10.0.0.9")), true)
	code, out, _ := f.run(termstyle.Style{Terminal: true, Color: true}, "--json", f.url)
	if code != 3 || strings.Contains(out, "\x1b[") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, k := range []string{"current", "new", "missing", "changed", "added", "accepted", "logins_would_stop", "next"} {
		if _, ok := got[k]; !ok {
			t.Errorf("no key %q in %s", k, out)
		}
	}
	if regexp.MustCompile(`"[a-z]*[A-Z][A-Za-z]*":`).MatchString(out) {
		t.Errorf("a key is not snake_case:\n%s", out)
	}
}

// Colour only in a terminal.
func TestCompareColourOnlyInATerminal(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"), cmpDev("leaf-02", "arista_eos", "10.0.0.2")),
		cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1")), true)
	_, out, _ := f.run(termstyle.Style{Terminal: true, Color: true, UTF8: true}, f.url)
	if !strings.Contains(out, "\x1b[") {
		t.Errorf("no colour in a terminal:\n%s", out)
	}
	_, out, _ = f.compare()
	if strings.Contains(out, "\x1b[") {
		t.Errorf("colour in a pipe:\n%s", out)
	}
}

// Nothing secret is printed: no key, no certificate, no key file's content; key names only.
func TestCompareNeverPrintsASecret(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpPinned("leaf-01", "arista_eos", "10.0.0.1", "key_ref: prod_key")),
		cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1")), true)
	for _, args := range [][]string{{}, {"--all"}, {"--json"}} {
		_, out, errOut := f.compare(args...)
		all := out + errOut
		raw, _ := os.ReadFile(f.key)
		if strings.Contains(all, secretWord) || strings.Contains(all, "PRIVATE KEY") || strings.Contains(all, strings.TrimSpace(string(raw))) {
			t.Fatalf("%v printed a secret:\n%s", args, all)
		}
		if !strings.Contains(all, "prod_key") {
			t.Errorf("%v: the key's name is not there:\n%s", args, all)
		}
	}
}

// tree is every file under dir with its size and mode, and the names only a compare could leave behind.
func cmpTree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s %d %v\n", p, fi.Size(), fi.Mode())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

var _ http.Handler
