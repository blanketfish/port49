package port49d

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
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

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/edkey"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/invcompare"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/secretref"
	"github.com/blanketfish/port49/internal/termstyle"
	"github.com/blanketfish/port49/internal/testpki"
)

const comparePolicy = `
platform_set: 1.4.0
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
keys:
  lab_key:
    current: {version: 1, secret_ref: env:PORT49_KEY_LAB}
  prod_key:
    current: {version: 1, secret_ref: env:PORT49_KEY_PROD}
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

// cmpRange is the devices leaf-FROM to leaf-TO at 10.0.0.i, with extra attributes in each line.
func cmpRange(from, to int) []string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, cmpDev(fmt.Sprintf("leaf-%02d", i), "arista_eos", fmt.Sprintf("10.0.0.%d", i)))
	}
	return out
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
	return newCmpFixtureWith(t, comparePolicy, current, next, readers)
}

// newCmpFixtureWith is newCmpFixture with the policy of port49d and of the service.
func newCmpFixtureWith(t *testing.T, policyBody, current, next string, readers bool) *cmpFixture {
	t.Helper()
	t.Setenv("PORT49_KEY_LAB", secretWord)
	t.Setenv("PORT49_KEY_PROD", secretWord)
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
	f.write(filepath.Join(f.dir, "policy.yaml"), policyBody, 0o600)
	f.inv = filepath.Join(f.dir, "inventory.yaml")
	f.write(f.inv, current, 0o600)
	f.state = filepath.Join(f.dir, "state")
	if err := os.Mkdir(f.state, 0o700); err != nil {
		t.Fatal(err)
	}

	// The service: its policy is its own, as a real one's is a copy.
	f.write(filepath.Join(f.dir, "svc-policy.yaml"), policyBody, 0o600)
	f.src = filepath.Join(f.dir, "source.yaml")
	f.write(f.src, next, 0o644)
	m := inventory.NewMetrics(prometheus.NewRegistry())
	f.syncer = &inventory.Syncer{Sources: []inventory.Source{inventory.FileSource{SourceName: "lab_file", Path: f.src}},
		MaxRemovedPercent: 100, PolicyFile: filepath.Join(f.dir, "svc-policy.yaml"), Key: f.priv, Metrics: m,
		Now: time.Now, Log: io.Discard, State: inventory.State{Dir: filepath.Join(f.dir, "svc-state"), Keep: 8}}
	api := &inventory.API{Syncer: f.syncer, Runs: inventory.NewRuns(f.syncer, io.Discard), Now: time.Now, Log: io.Discard, Metrics: m}
	if readers {
		api.Readers = []string{testpki.InvDaemonID}
	}
	scert, cas, err := broker.LoadInventoryTLS(filepath.Join(pki, testpki.InvServerCert), filepath.Join(pki, testpki.InvServerKey),
		f.ca)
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
	f.keepLastRun(policyBody, current)
	return f
}

// keepLastRun is the record a running port49d leaves: the policy and the inventory file in force, by the bytes.
func (f *cmpFixture) keepLastRun(policyBody, inventoryBody string) {
	f.t.Helper()
	spool := filepath.Join(f.dir, "acct.jsonl")
	f.write(spool+".last_policy.yaml", policyBody, 0o600)
	f.write(spool+".last_inventory.yaml", inventoryBody, 0o600)
	rec, err := json.Marshal(lastRun{Version: lastRunVersion, Policy: keptFile{InForce: engine.HashOf([]byte(policyBody))},
		Inventory: keptFile{InForce: engine.HashOf([]byte(inventoryBody))}})
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(spool+".last_run.json", string(rec), 0o600)
}

// forgetLastRun is a port49d that has never run on this file.
func (f *cmpFixture) forgetLastRun() {
	f.t.Helper()
	spool := filepath.Join(f.dir, "acct.jsonl")
	for _, n := range []string{".last_run.json", ".last_policy.yaml", ".last_inventory.yaml"} {
		if err := os.Remove(spool + n); err != nil {
			f.t.Fatal(err)
		}
	}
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
	return source + "policy_file: " + filepath.Join(f.dir, "policy.yaml") + "\n" +
		"encryption: {current: {id: v1, secret_ref: env:COMPARE_ENC}}\n" +
		"accounting: {spool_path: " + filepath.Join(f.dir, "acct.jsonl") + "}\n" +
		"stores:\n  directory:\n    backend: etcd\n    etcd:\n      endpoints: [https://127.0.0.1:2379]\n      ca_file: " + f.ca +
		"\n      port49d: {cert_file: " + f.cert + ", key_file: " + f.key + "}\n"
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
	if first, _, _ := strings.Cut(out, "\n"); first != "Safe to switch: port49d would accept this list, and no login stops." {
		t.Errorf("the first line is not the answer: %q", first)
	}
	for _, want := range []string{"2 devices", "same"} {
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
	f := newCmpFixture(t, cmpDevices(cmpRange(1, 20)...), cmpDevices(cmpRange(1, 19)...), true)
	code, out, _ := f.compare()
	if code != 3 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if first, _, _ := strings.Cut(out, "\n"); first != "Don't switch yet: logins would stop on 1 device." {
		t.Errorf("the first line is not the answer: %q", first)
	}
	for _, want := range []string{"Missing from the new list (1 device)", "leaf-20", "20 devices", "19 devices", "Add the 1 device that the list leaves out"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

// Too many devices gone at once is what port49d would refuse; a small fleet loses no device free, as for the service's list.
func TestCompareRefusesAListThatDropsTooMuch(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpRange(1, 4)...), cmpDevices(cmpRange(1, 2)...), true)
	code, out, _ := f.compare()
	if first, _, _ := strings.Cut(out, "\n"); code != 3 || !strings.HasPrefix(first, "port49d would refuse this list: ") || !strings.Contains(out, "inventory.max_removed_percent") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	f = newCmpFixture(t, cmpDevices(cmpRange(1, 5)...), cmpDevices(cmpRange(1, 4)...), true)
	code, out, _ = f.compare("--json")
	if code != 3 || !strings.Contains(out, `"accepted": false`) {
		t.Fatalf("one of five devices is a fifth, and a reload of the service's list refuses that: exit %d\n%s", code, out)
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
	if first, _, _ := strings.Cut(out, "\n"); first != "Don't switch yet: logins would stop on 3 devices." {
		t.Errorf("the first line is not the answer, or does not count a device with another key or address: %q", first)
	}
	tk := "TACACS+ " + "key "
	for _, want := range []string{"leaf-01", tk + "prod_key → " + tk + "lab_key", "leaf-02", "tls → " + tk + "lab_key", "leaf-03",
		"address 10.0.0.3 → 10.0.0.33", "leaf-04", "platform arista_eos → cisco_nxos", "Would be answered as another platform",
		"Change the TACACS+ key, transport or address"} {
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
	if first, _, _ := strings.Cut(out, "\n"); code != 3 || !strings.HasPrefix(first, "port49d would refuse this list: ") || !strings.Contains(out, "inventory.max_connection_changes (3)") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	// The limit is port49d.yaml's.
	f.write(f.cfg, f.config("inventory_file: "+f.inv+"\ninventory: {max_connection_changes: 5}\n"), 0o600)
	if code, out, _ := f.compare("--all"); strings.Contains(out, "port49d would refuse this list") {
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
	_, other, _ := ed25519.GenerateKey(rand.Reader) // another key
	_, otherPub, _ := edkey.EncodeEd25519(other)
	wrong := filepath.Join(f.dir, "other.pub")
	f.write(wrong, string(otherPub), 0o644)
	var out, errOut bytes.Buffer
	code := inventoryCompare([]string{"--config", f.cfg, "--verify-key", wrong, f.url}, compareEnv{out: &out, err: &errOut, style: plain, now: time.Now})
	if code != 1 || !strings.Contains(errOut.String(), "signed by another inventory signing key") || !strings.Contains(errOut.String(), "signing.pub") {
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
		if code != 1 || !strings.Contains(errOut, "sudo -u port49d port49d inventory compare") || !strings.Contains(errOut, "the user port49d runs as") ||
			strings.Contains(errOut, "chown") {
			t.Fatalf("exit %d: %s", code, errOut)
		}
	})
	t.Run("no etcd certificate to show", func(t *testing.T) {
		f := newCmpFixture(t, both, both, true)
		f.write(f.cfg, "inventory_file: "+f.inv+"\npolicy_file: "+filepath.Join(f.dir, "policy.yaml")+"\n"+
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
	f := newCmpFixture(t, cmpDevices(cmpRange(1, 20)...), cmpDevices(cmpRange(1, 20)...), true)
	// What port49d stored the last time it took a list: the service's first one.
	c, err := inventory.NewClient(f.url, f.ca, f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, _, err := c.Bundle(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	f.write(filepath.Join(f.state, "bundle.json"), string(raw), 0o600)
	f.source(cmpDevices(cmpRange(1, 19)...))
	f.write(f.cfg, f.config("inventory:\n  service:\n    url: "+f.url+"\n    ca_file: "+f.ca+"\n    tls_cert_file: "+f.cert+
		"\n    tls_key_file: "+f.key+"\n    verify_key_files: ["+f.pub+"]\n    state_dir: "+f.state+"\n"), 0o600)
	code, out, errOut := f.compare()
	if code != 3 || !strings.Contains(out, "already takes its devices from the inventory service") ||
		!strings.Contains(out, "leaf-20") || !strings.HasPrefix(out, "Don't switch yet: logins would stop on 1 device.") {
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
	f := newCmpFixture(t, cmpDevices(cmpRange(1, 20)...), cmpDevices(append(cmpRange(1, 19), cmpDev("leaf-99", "arista_eos", "10.0.0.99"))...), true)
	code, out, _ := f.run(termstyle.Style{Terminal: true, Color: true}, "--json", f.url)
	if code != 3 || strings.Contains(out, "\x1b[") || !strings.Contains(out, `"devices_stopping": 1`) {
		t.Fatalf("exit %d\n%s", code, out)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, k := range []string{"verdict", "answer", "current", "new", "stops", "changes", "added", "accepted", "logins_would_stop", "devices_stopping", "next"} {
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
	f := newCmpFixture(t, cmpDevices(cmpRange(1, 20)...), cmpDevices(cmpRange(1, 19)...), true)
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

// cmpKeys is the keys and key groups of comparePolicy, for policies that differ in their scopes.
const cmpKeys = `keys:
  lab_key:
    current: {version: 1, secret_ref: env:PORT49_KEY_LAB}
  prod_key:
    current: {version: 1, secret_ref: env:PORT49_KEY_PROD}
key_groups:
  - {match: {cidr: 10.0.0.0/8}, key_ref: lab_key}
  - {match: {cidr: 192.168.0.0/16}, key_ref: prod_key}
  - {match: {attributes: {site: lab}}, key_ref: lab_key}
`

// cmpPol is a policy of alice and bob with the scopes and grants given.
func cmpPol(extra, scopes, grants string) string {
	roles := "{name: r, privilege: admin, permit: [\"**\"]}"
	if extra != "" {
		roles += ", {name: bad, privilege: unmapped, permit: [\"**\"]}"
	}
	return "platform_set: 1.4.0\n" + extra + "scopes: " + scopes + "\nroles: [" + roles + "]\n" +
		"subjects: [{name: s, principal: [\"user:alice@example.com\"], username: alice, token_ttl: 60s}, " +
		"{name: t, principal: [\"user:bob@example.com\"], username: bob, token_ttl: 60s}]\ngrants: " + grants + "\n" + cmpKeys
}

// at is the devices leaf-FROM to leaf-TO with an attribute and a platform.
func cmpAt(from, to int, platform, attrs string) []string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, cmpPinned(fmt.Sprintf("leaf-%02d", i), platform, fmt.Sprintf("10.0.0.%d", i), "attributes: {"+attrs+"}"))
	}
	return out
}

// Each way a login can stop, said in plain words, counted as a device, and an exit of 3.
func TestCompareCountsEveryLoginThatWouldStop(t *testing.T) {
	scopeLab := "[{name: lab, match: {site: lab}}]"
	partial := "[{name: lab, match: {site: lab}}, {name: everyone, match: {}}]"
	nxosEos := "[{name: eos, match: {platform: arista_eos}}, {name: nxos, match: {platform: cisco_nxos}}]"
	for _, c := range []struct {
		name, policy, cur, next, config string
		reason, text                    string
	}{
		{"nobody can log in any more", cmpPol("", scopeLab, "[{subject: s, scope: lab, roles: [r]}]"),
			cmpDevices(cmpAt(1, 20, "arista_eos", "site: lab")...), cmpDevices(append(cmpAt(1, 1, "arista_eos", "site: hq"), cmpAt(2, 20, "arista_eos", "site: lab")...)...),
			"", stopNoAccess, "no scope with a grant selects them any more"},
		{"some people lose it", cmpPol("", partial, "[{subject: s, scope: lab, roles: [r]}, {subject: t, scope: everyone, roles: [r]}]"),
			cmpDevices(cmpAt(1, 20, "arista_eos", "site: lab")...), cmpDevices(append(cmpAt(1, 1, "arista_eos", "site: hq"), cmpAt(2, 20, "arista_eos", "site: lab")...)...),
			"", stopScope, "some people would lose access to them"},
		{"the policy would not serve it", comparePolicy, cmpDevices(cmpRange(1, 20)...),
			cmpDevices(append(cmpRange(2, 20), cmpDev("leaf-01", "arista_eos", "172.16.0.1"))...), "inventory: {max_removed_percent: 100}\n",
			stopNotServed, "port49d would not serve them"},
		{"no address left", cmpPol("", "[{name: all_devices, match: {}}]", "[{subject: s, scope: all_devices, roles: [r]}]"), cmpDevices(cmpRange(1, 20)...),
			cmpDevices(append(cmpRange(2, 20), "  - {name: leaf-01, platform: arista_eos, attributes: {site: lab}}\n")...), "inventory: {max_removed_percent: 100}\n",
			stopNoAddress, "with no address"},
		{"one of two addresses goes", comparePolicy,
			cmpDevices(append(cmpRange(2, 20), "  - {name: leaf-01, platform: arista_eos, addresses: [10.0.0.1, 10.1.0.1]}\n")...),
			cmpDevices(cmpRange(1, 20)...), "", stopAddress, "logins from it stop"},
		{"the policy would quarantine it", cmpPol("privilege_levels: [{name: readonly}, {name: operator}, {name: unmapped}, {name: admin}]\n", nxosEos,
			"[{subject: s, scope: eos, roles: [bad]}, {subject: s, scope: nxos, roles: [r]}]"),
			cmpDevices(cmpAt(1, 20, "cisco_nxos", "site: lab")...), cmpDevices(append(cmpAt(2, 20, "cisco_nxos", "site: lab"), cmpAt(1, 1, "arista_eos", "site: lab")...)...),
			"inventory: {max_removed_percent: 100}\n", stopQuarantine, "quarantine"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newCmpFixtureWith(t, c.policy, c.cur, c.next, true)
			if c.config != "" {
				f.write(f.cfg, f.config("inventory_file: "+f.inv+"\n"+c.config), 0o600)
			}
			code, out, _ := f.compare()
			if code != 3 || !strings.HasPrefix(out, "Don't switch yet: logins would stop on 1 device.") || !strings.Contains(out, c.text) ||
				strings.Contains(out, "Safe to switch") {
				t.Fatalf("exit %d\n%s", code, out)
			}
			_, js, _ := f.compare("--json")
			if !strings.Contains(js, `"reason": "`+c.reason+`"`) || !strings.Contains(js, `"devices_stopping": 1`) {
				t.Fatalf("the reason is not %s in:\n%s", c.reason, js)
			}
			for _, jargon := range []string{"admission_changed", "attributes_changed", "scope_joined", "scope_left"} {
				if strings.Contains(out, jargon) {
					t.Errorf("the text says %s:\n%s", jargon, out)
				}
			}
		})
	}
}

// A name in port49d's own inventory file is printed as one line, never as a terminal's escape code.
func TestCompareNeverPrintsAnEscapeCodeFromAName(t *testing.T) {
	evil := "  - {name: \"leaf-\\e[31mred\", platform: arista_eos, addresses: [10.0.0.99]}\n"
	f := newCmpFixture(t, cmpDevices(append(cmpRange(1, 19), evil)...), cmpDevices(cmpRange(1, 19)...), true)
	code, out, errOut := f.compare()
	if strings.Contains(out+errOut, "\x1b") {
		t.Fatalf("an escape code is printed (exit %d):\n%q", code, out+errOut)
	}
	if code != 3 || !strings.Contains(out, "leaf-?[31mred") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

// inventory.approve_changes lets exactly the changes it names through, as a reload does.
func TestCompareReadsApproveChanges(t *testing.T) {
	var cur, next []string
	for i := 1; i <= 5; i++ {
		a := fmt.Sprintf("10.0.0.%d", i)
		cur = append(cur, cmpPinned(fmt.Sprintf("sw%d", i), "arista_eos", a, "key_ref: prod_key"))
		next = append(next, cmpDev(fmt.Sprintf("sw%d", i), "arista_eos", a))
	}
	f := newCmpFixture(t, cmpDevices(cur...), cmpDevices(next...), true)
	_, out, _ := f.compare()
	m := regexp.MustCompile(`inventory\.approve_changes: ([0-9a-f]{16})`).FindStringSubmatch(out)
	if m == nil || !strings.HasPrefix(out, "port49d would refuse this list: ") {
		t.Fatalf("not refused with an ID:\n%s", out)
	}
	f.write(f.cfg, f.config("inventory_file: "+f.inv+"\ninventory: {approve_changes: "+m[1]+"}\n"), 0o600)
	code, out, _ := f.compare()
	if strings.Contains(out, "would refuse") || !strings.HasPrefix(out, "Don't switch yet: logins would stop on 5 devices.") || code != 3 {
		t.Fatalf("the ID is not read, or the logins are not counted: exit %d\n%s", code, out)
	}
	f.write(f.cfg, f.config("inventory_file: "+f.inv+"\ninventory: {approve_changes: 0000000000000000}\n"), 0o600)
	if _, out, _ := f.compare(); !strings.HasPrefix(out, "port49d would refuse this list: ") {
		t.Fatalf("another ID lets it through:\n%s", out)
	}
}

// A list dated ahead of this clock is refused, as a reload refuses it.
func TestCompareRefusesAListDatedInTheFuture(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpRange(1, 20)...), cmpDevices(cmpRange(1, 20)...), true)
	f.syncer.Now = func() time.Time { return time.Now().Add(24 * time.Hour) }
	f.source(cmpDevices(cmpRange(1, 21)...))
	code, out, _ := f.compare()
	if code != 3 || !strings.HasPrefix(out, "port49d would refuse this list: ") || !strings.Contains(out, "clock") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

// With port49d run as root, it says which user to run as and never tells anyone to give a key file to root.
func TestCompareAsRootSaysWhichUserToRunAs(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpRange(1, 2)...), cmpDevices(cmpRange(1, 2)...), true)
	defer func(g func() int) { fence.Geteuid = g }(fence.Geteuid)
	fence.Geteuid = func() int { return 0 }
	code, out, errOut := f.compare("--all")
	if code != 1 || out != "" || !strings.Contains(errOut, "sudo -u port49d port49d inventory compare --config "+f.cfg+" --verify-key "+f.pub+
		" --all "+f.url) || strings.Contains(errOut, "sudo port49d") || strings.Contains(errOut, "chown") ||
		!strings.Contains(errOut, "Do not change who owns the files") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	var o, e bytes.Buffer
	code = inventoryCompare([]string{"--as-root", "--config", f.cfg, "--verify-key", f.pub, f.url}, compareEnv{out: &o, err: &e, style: plain, now: time.Now})
	if strings.Contains(e.String(), "running this as root") {
		t.Fatalf("--as-root is refused as root: exit %d\n%s%s", code, o.String(), e.String())
	}
}

// Each fault of the ask says what is wrong and what to do, not the nearest cause.
func TestCompareFaultsNameTheirOwnCause(t *testing.T) {
	cr := credentials{ca: "/etc/port49/etcd/ca.pem", cert: "/etc/port49/etcd/port49d.pem", key: "/etc/port49/etcd/port49d-key.pem"}
	opened := func(msg string) error { return &invcompare.OpenError{Err: errors.New(msg)} }
	for _, c := range []struct {
		name string
		err  error
		want []string
		not  []string
	}{
		{"unknown signing key", &invcompare.OpenError{Err: fmt.Errorf("%w: signed by x", bundle.ErrUnknownKey)}, []string{"another inventory signing key", "--verify-key"}, nil},
		{"signature", opened("bundle: the document's signature by x does not verify"), []string{"signature does not match", "changed on the way"}, nil},
		{"not a list", opened("bundle: the sealed document does not parse"), []string{"not an inventory list", "proxy"}, []string{"signing.pub"}},
		{"newer format", opened("bundle: the document is not in format port49-bundle/9"), []string{"different versions", "Update port49d"}, []string{"signing.pub"}},
		{"wrong host name", &invcompare.FetchError{Err: x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{"inv.example.com"}}, Host: "10.1.1.1"}},
			[]string{"certificate for other names", "The CA is right"}, []string{"not issued by the CA"}},
		{"expired", &invcompare.FetchError{Err: x509.CertificateInvalidError{Reason: x509.Expired}}, []string{"has expired", "clock"}, []string{"not issued by the CA"}},
		{"wrong CA", &invcompare.FetchError{Err: x509.UnknownAuthorityError{}}, []string{"not issued by the CA in /etc/port49/etcd/ca.pem"}, nil},
		{"our certificate expired", &invcompare.FetchError{Err: errors.New("remote error: tls: expired certificate")}, []string{"has expired", cr.cert}, []string{"not issued by"}},
		{"timeout", &invcompare.FetchError{Err: context.DeadlineExceeded}, []string{"did not answer within 1m0s", "firewall"}, nil},
		{"not found", &invcompare.FetchError{Err: errors.New("the inventory service answered 404 (not_found)")}, []string{"not the inventory service's API", "8445"}, nil},
		{"redirect", &invcompare.FetchError{Err: errors.New("the inventory service answered 302 (an unreadable error)")}, []string{"redirect", "not a proxy"}, nil},
		{"server error", &invcompare.FetchError{Err: errors.New("the inventory service answered 500 (internal)")}, []string{"failed", "its log"}, nil},
		{"too big", &invcompare.FetchError{Err: errors.New("the inventory service sent more than 67108864 bytes")}, []string{"more than a list can be"}, nil},
		{"not listed", &invcompare.FetchError{Err: errors.New("the inventory service answered 403 (forbidden)")}, []string{"does not list this certificate", "readers"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmp := &comparison{rawURL: "https://inv.example.com:8445", verifyFrom: "--verify-key"}
			got := cmp.serviceFault(c.err, cr)
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("no %q in: %s", w, got)
				}
			}
			for _, n := range c.not {
				if strings.Contains(got, n) {
					t.Errorf("says %q, which is not the cause: %s", n, got)
				}
			}
		})
	}
	// The key is named where it came from.
	cmp := &comparison{rawURL: "https://inv.example.com:8445", verifyFrom: "inventory.service.verify_key_files in port49d.yaml"}
	if got := cmp.serviceFault(opened("bundle: the document's signature by x does not verify"), cr); !strings.Contains(got, "inventory.service.verify_key_files") {
		t.Errorf("the key's origin is not said: %s", got)
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}

func engineHash(s string) string { return engine.HashOf([]byte(s)) }

func removeFile(p string) error { return os.Remove(p) }

// The policy's keys for the devices are read when port49d takes a list. A file missing here is a refusal, not "Safe to switch";
// a key from an environment variable can't be looked for from here, and the output says so.
func TestCompareLooksForThePolicysTACACSKeys(t *testing.T) {
	both := cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"))
	body := strings.ReplaceAll(comparePolicy, "env:PORT49_KEY_PROD", "file:%s")
	setup := func(t *testing.T, make bool) *cmpFixture {
		f := newCmpFixture(t, both, both, true)
		kd := filepath.Join(f.dir, "keys")
		if err := os.Mkdir(kd, 0o700); err != nil {
			t.Fatal(err)
		}
		kf := filepath.Join(kd, "prod.secret")
		if make {
			f.write(kf, secretWord+"\n", 0o600)
		}
		f.write(filepath.Join(f.dir, "policy.yaml"), fmt.Sprintf(body, kf), 0o600)
		f.write(f.cfg, f.config("inventory_file: "+f.inv+"\n")+"key_secret_refs: {file_dir: "+kd+"}\n", 0o600)
		return f
	}
	t.Run("a key file that is not there", func(t *testing.T) {
		f := setup(t, false)
		code, out, errOut := f.compare()
		if code != 3 || !strings.Contains(out, "port49d would refuse this list: a TACACS+ "+"key") || strings.Contains(out, "Safe to switch") {
			t.Fatalf("exit %d\n%s%s", code, out, errOut)
		}
	})
	t.Run("a key file that is there", func(t *testing.T) {
		f := setup(t, true)
		code, out, errOut := f.compare()
		if code != 0 || !strings.Contains(out, "Safe to switch") || strings.Contains(out+errOut, secretWord) {
			t.Fatalf("exit %d\n%s%s", code, out, errOut)
		}
	})
	t.Run("a key from an environment variable", func(t *testing.T) {
		f := newCmpFixture(t, both, both, true)
		code, out, _ := f.compare()
		if code != 0 || !strings.Contains(out, "Not checked") || strings.Contains(out, secretWord) {
			t.Fatalf("exit %d\n%s", code, out)
		}
	})
}

// scopeTouch is a policy with a scope that asks for a key touch of the devices at hq, which have no touch to give before.
func scopeTouch() string {
	return cmpPol("", "[{name: all_devices, match: {}}, {name: hq, match: {site: hq}, on_missing: exclude, security_log: true, "+
		"per_login_mfa: {accept: [hardware_key_touch]}}]", "[{subject: s, scope: all_devices, roles: [r]}]")
}

// A list that loses no login can still change how the devices work, so it is not "Safe": the platform, and the second factor.
func TestCompareChecksChangesThatLoseNoLoginFirst(t *testing.T) {
	t.Run("another platform", func(t *testing.T) {
		f := newCmpFixture(t, cmpDevices(cmpRange(1, 20)...), cmpDevices(cmpAt(1, 20, "cisco_iosxe", "")...), true)
		code, out, _ := f.compare()
		if first, _, _ := strings.Cut(out, "\n"); code != 3 || first != "Check these changes first: 20 devices would work differently." {
			t.Fatalf("exit %d\n%s", code, out)
		}
		if !strings.Contains(out, "Would be answered as another platform") || strings.Contains(out, "Safe to switch") {
			t.Fatalf("the platform change is not said:\n%s", out)
		}
		_, js, _ := f.compare("--json")
		if !strings.Contains(js, `"verdict": "check_first"`) || !strings.Contains(js, `"devices_working_differently": 20`) {
			t.Fatalf("%s", js)
		}
	})
	t.Run("a key touch asked for", func(t *testing.T) {
		f := newCmpFixtureWith(t, scopeTouch(), cmpDevices(cmpAt(1, 20, "arista_eos", "site: lab")...), cmpDevices(cmpAt(1, 20, "arista_eos", "site: hq")...), true)
		code, out, _ := f.compare()
		if code != 3 || !strings.HasPrefix(out, "Check these changes first: 20 devices would work differently.") ||
			!strings.Contains(out, "Their logins would then need a security key touch (20 devices)") {
			t.Fatalf("exit %d\n%s", code, out)
		}
	})
	t.Run("a key touch undone", func(t *testing.T) {
		f := newCmpFixtureWith(t, scopeTouch(), cmpDevices(cmpAt(1, 20, "arista_eos", "site: hq")...), cmpDevices(cmpAt(1, 20, "arista_eos", "site: lab")...), true)
		code, out, _ := f.compare()
		if code != 3 || !strings.Contains(out, "Their logins would then need no second factor any more (20 devices)") {
			t.Fatalf("exit %d\n%s", code, out)
		}
	})
	t.Run("another address", func(t *testing.T) {
		f := newCmpFixture(t, cmpDevices(cmpRange(1, 3)...), cmpDevices(append(cmpRange(2, 3),
			"  - {name: leaf-01, platform: arista_eos, addresses: [10.0.0.1, 10.1.0.1]}\n")...), true)
		code, out, _ := f.compare()
		if code != 3 || !strings.HasPrefix(out, "Check these changes first: 1 device would work differently.") ||
			!strings.Contains(out, "Would get another address (1 device)") {
			t.Fatalf("exit %d\n%s", code, out)
		}
	})
	t.Run("new devices alone stay safe", func(t *testing.T) {
		f := newCmpFixture(t, cmpDevices(cmpRange(1, 3)...), cmpDevices(cmpRange(1, 4)...), true)
		if code, out, _ := f.compare(); code != 0 || !strings.HasPrefix(out, "Safe to switch") {
			t.Fatalf("exit %d\n%s", code, out)
		}
	})
}

// The next step fits the install and the cause, and does not tell anyone to replace what their config doesn't have.
func TestCompareNextStepsFitTheInstall(t *testing.T) {
	both := cmpDevices(cmpRange(1, 3)...)
	f := newCmpFixture(t, both, both, true)
	_, out, _ := f.compare()
	for _, want := range []string{"systemd:", "add the inventory.service block", "remove inventory_file if it is there", "Compose: docker compose up -d",
		"Helm: helm upgrade", "install/devices/netbox-nautobot/#point-at-service"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "replace inventory_file") {
		t.Errorf("tells to replace a setting that a default config has not:\n%s", out)
	}
	for _, c := range []struct{ why, want string }{
		{"more than inventory.max_removed_percent (10%)", "raise inventory.max_removed_percent"},
		{"more than inventory.max_connection_changes (3)", "inventory.approve_changes"},
		{"the new inventory names no device", "Tag devices in NetBox or Nautobot"},
		{"bundle 4, published 2026-12-28T07:00:00Z, is not later than bundle 4 in force, published 2026-12-28T07:00:00Z: investigate the service and whoever can answer as it, and this restored from an older copy", "Check the clocks"},
		{"port49-inventory was restored from an older copy while netbox can't be read, so a device that you removed since may be back", "Get the source that the refusal names working again"},
		{"port49-inventory was restored from an older copy, and its inventory brings back 1 device", "port49-inventory sync --dry-run"},
		{"nothing that you change reaches port49 now. The service's sequence went back to or below 42; the new inventory gives 5 devices another shared key, more than inventory.max_connection_changes (3)", "port49-inventory sync --approve ID --device NAME"},
		{"is published 2h0m0s, more than 5m0s after this host's clock", "Check the clocks"},
		{"bundle 3 is not later than bundle 3", "Check the clocks"},
		{"keys.lab_key version 1 secret_ref file:/x: no such file", "Put the key file where the policy's secret_ref says"},
		{"address 300.1.1.1 is not an IP address", "Fix what the refusal says"},
		{"leaf-01 has no address", "Fix what the refusal says"},
		{"port49 still treats whoever connects from 10.0.0.2 as sw2. The inventory says it's sw1 now", "Two devices claim one address"},
		{"anything else", "Fix what the refusal says"},
	} {
		if got := refusalStep(c.why); !strings.Contains(got, c.want) || strings.Contains(got, "Do what the reason says") {
			t.Errorf("%q: %q", c.why, got)
		}
	}
}

// port49d starts with the policy of its last run if it refused the one on disk. Compare judges with that one, and says so.
func TestCompareJudgesWithThePolicyTheNextStartUses(t *testing.T) {
	// 19 devices on the lab key and one on the prod key; the new list moves that one to an address no key group has.
	cur := cmpDevices(append(cmpRange(1, 19), cmpDev("leaf-20", "arista_eos", "192.168.0.20"))...)
	next := cmpDevices(append(cmpRange(1, 19), cmpDev("leaf-20", "arista_eos", "172.16.0.20"))...)
	both := cur
	f := newCmpFixture(t, cur, next, true)
	// The policy on disk loses the key group of the second device, and port49d refused that edit.
	edited := strings.Replace(comparePolicy, "  - {match: {cidr: 192.168.0.0/16}, key_ref: prod_key}\n", "", 1)
	if edited == comparePolicy {
		t.Fatal("the edit changed nothing")
	}
	f.write(filepath.Join(f.dir, "policy.yaml"), edited, 0o600)
	_, v, err := policyVersion(filepath.Join(f.dir, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	spool := filepath.Join(f.dir, "acct.jsonl")
	rec, _ := json.Marshal(lastRun{Version: lastRunVersion, Policy: keptFile{InForce: engine.HashOf([]byte(comparePolicy)),
		Refused: &refusedFile{Version: v, Why: "a device has no key"}}, Inventory: keptFile{InForce: engine.HashOf([]byte(both))}})
	f.write(spool+".last_run.json", string(rec), 0o600)
	code, out, errOut := f.compare()
	if code != 3 || !strings.HasPrefix(out, "Don't switch yet: logins would stop on 1 device.") || !strings.Contains(out, "leaf-20") ||
		!strings.Contains(out, "port49d would not serve them") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if !strings.Contains(out, "this start uses the one from the last run") || !strings.Contains(out, "because port49d refused that file") {
		t.Fatalf("it does not say that the policy on disk was refused:\n%s", out)
	}
}

// When port49d's record of its last run can't be read, the policy of the next start isn't known, and the answer is not Safe.
func TestCompareIsNotSafeWhenItCannotTellWhichPolicyStarts(t *testing.T) {
	both := cmpDevices(cmpDev("leaf-01", "arista_eos", "10.0.0.1"))
	f := newCmpFixture(t, both, both, true)
	f.write(filepath.Join(f.dir, "acct.jsonl.last_run.json"), "not json", 0o600)
	code, out, _ := f.compare()
	if first, _, _ := strings.Cut(out, "\n"); code != 3 || !strings.HasPrefix(first, "Check first: ") || strings.Contains(out, "Safe to switch") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	_, js, _ := f.compare("--json")
	if !strings.Contains(js, `"verdict": "check_first"`) || strings.Contains(js, `"cannot_tell": []`) {
		t.Fatalf("%s", js)
	}
}

// With no record of a last run, port49d takes the first list at the switch without a reload's limits. The first line says what then
// happens, and agrees with the note: not that port49d would refuse it.
func TestCompareFirstLineAgreesWithTheNoteWithoutARecord(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpRange(1, 4)...), cmpDevices(cmpRange(1, 2)...), true)
	f.forgetLastRun()
	code, out, _ := f.compare()
	if first, _, _ := strings.Cut(out, "\n"); code != 3 || first != "Don't switch yet: logins would stop on 2 devices." {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(out, "no record of a last run") || !strings.Contains(out, "A reload would refuse this list") {
		t.Fatalf("the note is not there:\n%s", out)
	}
}

// The same with the service already named: the policy that port49d runs with is the last run's when it refused the one on disk.
func TestCompareWithTheServiceJudgesWithThePolicyOfTheLastRun(t *testing.T) {
	cur := cmpDevices(append(cmpRange(1, 19), cmpDev("leaf-20", "arista_eos", "192.168.0.20"))...)
	f := newCmpFixture(t, cur, cur, true)
	c, err := inventory.NewClient(f.url, f.ca, f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, _, err := c.Bundle(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	f.write(filepath.Join(f.state, "bundle.json"), string(raw), 0o600)
	f.source(cmpDevices(append(cmpRange(1, 19), cmpDev("leaf-20", "arista_eos", "172.16.0.20"))...))
	f.write(f.cfg, f.config("inventory:\n  service:\n    url: "+f.url+"\n    ca_file: "+f.ca+"\n    tls_cert_file: "+f.cert+
		"\n    tls_key_file: "+f.key+"\n    verify_key_files: ["+f.pub+"]\n    state_dir: "+f.state+"\n"), 0o600)
	edited := strings.Replace(comparePolicy, "  - {match: {cidr: 192.168.0.0/16}, key_ref: prod_key}\n", "", 1)
	f.write(filepath.Join(f.dir, "policy.yaml"), edited, 0o600)
	_, v, err := policyVersion(filepath.Join(f.dir, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(lastRun{Version: lastRunVersion, Policy: keptFile{InForce: engine.HashOf([]byte(comparePolicy)),
		Refused: &refusedFile{Version: v, Why: "a device has no key"}}})
	f.write(filepath.Join(f.dir, "acct.jsonl.last_run.json"), string(rec), 0o600)
	code, out, errOut := f.compare()
	if code != 3 || !strings.HasPrefix(out, "Don't switch yet: logins would stop on 1 device.") || !strings.Contains(out, "this start uses the one from the last run") ||
		!strings.Contains(out, "port49d would not serve them") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
}

// A scope whose only grant has expired gives nobody a login, so leaving it takes none away.
func TestCompareIgnoresAScopeWhoseGrantHasExpired(t *testing.T) {
	pol := cmpPol("", "[{name: lab, match: {site: lab}}, {name: everyone, match: {}}]",
		"[{subject: s, scope: lab, roles: [r], expires: 2020-01-01}, {subject: t, scope: everyone, roles: [r]}]")
	f := newCmpFixtureWith(t, pol, cmpDevices(cmpAt(1, 20, "arista_eos", "site: lab")...), cmpDevices(cmpAt(1, 20, "arista_eos", "site: hq")...), true)
	code, out, _ := f.compare()
	if code == 3 && strings.Contains(out, "Don't switch yet") {
		t.Fatalf("an expired grant counts:\n%s", out)
	}
}

// Two groups whose second factors share no method: a person in both is refused on a device that both grants reach. The policy is asked for
// the pair, so a device that moves into the second group's scope is counted as one where a login stops.
func TestCompareAsksForPeopleWhoAreInTwoGroups(t *testing.T) {
	pol := "platform_set: 1.4.0\n" +
		"scopes: [{name: za, match: {za: yes}}, {name: zb, match: {zb: yes}}]\n" +
		"roles: [{name: r1, privilege: admin, permit: [\"**\"], per_login_mfa: {accept: [idp_mfa]}}, " +
		"{name: r2, privilege: admin, permit: [\"**\"], per_login_mfa: {accept: [hardware_key_touch]}}]\n" +
		"subjects: [{name: g1, group: netops-a, token_ttl: 5m}, {name: g2, group: netops-b, token_ttl: 5m}]\n" +
		"grants: [{subject: g1, scope: za, roles: [r1]}, {subject: g2, scope: zb, roles: [r2]}]\n" + cmpKeys
	f := newCmpFixtureWith(t, pol, cmpDevices(cmpAt(1, 3, "arista_eos", "za: yes")...), cmpDevices(cmpAt(1, 3, "arista_eos", "za: yes, zb: yes")...), true)
	code, out, errOut := f.compare()
	if code != 3 || !strings.HasPrefix(out, "Don't switch yet: logins would stop on 3 devices.") ||
		!strings.Contains(out, "people who are in both g1 and g2") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
}

// what the syncs fill in by default, which no rule in comparePolicy reads: the answer stays safe, in one line.
func TestCompareAttributesThatNoRuleReadsAreSafe(t *testing.T) {
	cur := cmpDevices(cmpRange(1, 3)...)
	next := cmpDevices(
		cmpPinned("leaf-01", "arista_eos", "10.0.0.1", "attributes: {site: a, role: core, location: x}"),
		cmpPinned("leaf-02", "arista_eos", "10.0.0.2", "attributes: {site: a, role: core, location: y}"),
		cmpPinned("leaf-03", "arista_eos", "10.0.0.3", "attributes: {site: b, role: edge, location: z}"))
	f := newCmpFixture(t, cur, next, true)
	code, out, _ := f.compare()
	if code != 0 || !strings.HasPrefix(out, "Safe to switch") ||
		!strings.Contains(out, "3 devices have new or changed attributes (location, role, site); no rule in your policy treats them differently") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

// A device that moves into a scope with another role: the commands, the session age, or who may log in change, and each says so.
func TestCompareChecksWhatARoleInAScopeChanges(t *testing.T) {
	policyWith := func(role, grants string) string {
		return "platform_set: 1.4.0\nscopes: [{name: all_devices, match: {}}, {name: hq, match: {site: hq}, on_missing: exclude}]\n" +
			"roles: [{name: r, privilege: admin, permit: [\"**\"]}, " + role + "]\n" +
			"subjects: [{name: s, principal: [\"user:alice@example.com\"], username: alice, token_ttl: 60s}, " +
			"{name: t, principal: [\"user:bob@example.com\"], username: bob, token_ttl: 60s}]\ngrants: " + grants + "\n" + cmpKeys
	}
	cur, next := cmpDevices(cmpAt(1, 3, "arista_eos", "site: lab")...), cmpDevices(cmpAt(1, 3, "arista_eos", "site: hq")...)
	for _, c := range []struct{ name, policy, want string }{
		{"a shorter session", policyWith("{name: short, privilege: admin, max_session_age: 5m}",
			"[{subject: s, scope: all_devices, roles: [r]}, {subject: s, scope: hq, roles: [short]}]"), "Would give some people other rights there (3 devices)"},
		{"a command that is denied", policyWith("{name: ro, privilege: admin, deny: [\"configure **\"]}",
			"[{subject: s, scope: all_devices, roles: [r]}, {subject: s, scope: hq, roles: [ro]}]"), "Would give some people other rights there (3 devices)"},
		{"more people may log in", policyWith("{name: ro, privilege: admin, permit: [\"show **\"]}",
			"[{subject: s, scope: all_devices, roles: [r]}, {subject: t, scope: hq, roles: [ro]}]"), "Would let more people log in (3 devices)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newCmpFixtureWith(t, c.policy, cur, next, true)
			code, out, errOut := f.compare()
			if code != 3 || !strings.HasPrefix(out, "Check these changes first: 3 devices would work differently.") || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d\n%s%s", code, out, errOut)
			}
		})
	}
}

// A device that gets another second factor and other rules is listed under both.
func TestCompareListsTheSecondFactorAndTheRulesBoth(t *testing.T) {
	pol := "platform_set: 1.4.0\nscopes: [{name: all_devices, match: {}}, {name: hq, match: {site: hq}, on_missing: exclude, security_log: true, " +
		"per_login_mfa: {accept: [hardware_key_touch]}}]\n" +
		"roles: [{name: r, privilege: admin, permit: [\"**\"]}, {name: short, privilege: admin, permit: [\"**\"], max_session_age: 5m}]\n" +
		"subjects: [{name: s, principal: [\"user:alice@example.com\"], username: alice, token_ttl: 60s}]\n" +
		"grants: [{subject: s, scope: all_devices, roles: [r]}, {subject: s, scope: hq, roles: [short]}]\n" + cmpKeys
	f := newCmpFixtureWith(t, pol, cmpDevices(cmpAt(1, 3, "arista_eos", "site: lab")...), cmpDevices(cmpAt(1, 3, "arista_eos", "site: hq")...), true)
	_, out, _ := f.compare()
	if !strings.Contains(out, "Their logins would then need a security key touch (3 devices)") ||
		!strings.Contains(out, "Would give some people other rights there (3 devices)") {
		t.Fatalf("%s", out)
	}
}

// The reload asks the policy for every key file again at a start. A key file that is not there is found as the start would find it.
func TestAStartIsRefusedForAKeyFileThatIsNotThereWithoutReadingOne(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpRange(1, 2)...), cmpDevices(cmpRange(1, 2)...), true)
	kd := filepath.Join(f.dir, "keys")
	if err := os.Mkdir(kd, 0o700); err != nil {
		t.Fatal(err)
	}
	kf := filepath.Join(kd, "lab.secret")
	pol := strings.ReplaceAll(comparePolicy, "env:PORT49_KEY_LAB", "file:"+kf)
	pol = strings.ReplaceAll(pol, "env:PORT49_KEY_PROD", "file:"+kf)
	f.write(filepath.Join(f.dir, "policy.yaml"), pol, 0o600)
	f.write(f.cfg, f.config("inventory_file: "+f.inv+"\n")+"key_secret_refs: {file_dir: "+kd+"}\n", 0o600)
	cfg, err := config.LoadWith(f.cfg, config.RoleDaemon, secretref.NewChecking())
	if err != nil {
		t.Fatal(err)
	}
	inv, _, err := fencedInventory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := startFiles{policy: []byte(pol)}
	if err := s.usable(cfg, []admission.Inventory{inv}); err == nil {
		t.Fatal("a start with a key file that is not there is usable")
	}
	f.write(kf, secretWord, 0o600)
	if err := s.usable(cfg, []admission.Inventory{inv}); err != nil {
		t.Fatalf("a start with the key file there is not usable: %v", err)
	}
}

// reviewerPairs is two groups of people. g1's grants give priv-lvl 15 on scopes a and zz; g2 is held to readonly, with priv-lvl 1, on m. A person in both is
// let in while the device is in a and m, and refused when it joins zz, though neither group alone changes.
func reviewerPairs(grantsExtra string) string {
	return reviewerPairsOf("group", "", "g1", "g2", grantsExtra)
}

// reviewerPairsOf is reviewerPairs with the kind of the two subjects (group or workload_group), their names, and other subjects.
func reviewerPairsOf(kind, others, n1, n2, grantsExtra string) string {
	return "platform_set: 1.4.0\n" +
		"scopes: [{name: a, match: {za: yes}}, {name: m, match: {za: yes}}, {name: zz, match: {zz: yes}}]\n" +
		"roles: [{name: r, privilege: readonly, permit: [\"show **\"]}]\n" +
		"subjects: [{name: \"" + n1 + "\", " + kind + ": netops-a, token_ttl: 5m}, {name: \"" + n2 + "\", " + kind + ": netops-b, token_ttl: 5m}" + others + "]\n" +
		"grants: [{subject: \"" + n1 + "\", scope: a, roles: [r], attributes: {arista_eos: [\"priv-lvl*15\"]}}, " +
		"{subject: \"" + n1 + "\", scope: zz, roles: [r], attributes: {arista_eos: [\"priv-lvl*15\"]}}, " +
		"{subject: \"" + n2 + "\", scope: m, roles: [r]" + grantsExtra + "}]\n" + cmpKeys
}

// Too many pairs to ask for: the answer is not Safe. Line 1 says what was not checked, the exit is 3, and the output says at what size.
func TestCompareIsNotSafeWhenItCannotAskForPairs(t *testing.T) {
	old := maxPairAsks
	maxPairAsks = 1
	defer func() { maxPairAsks = old }()
	pol := reviewerPairs(", max_privilege: readonly, attributes: {arista_eos: [\"priv-lvl*1\"]}")
	f := newCmpFixtureWith(t, pol, cmpDevices(cmpAt(1, 3, "arista_eos", "za: yes")...), cmpDevices(cmpAt(1, 3, "arista_eos", "za: yes, zz: yes")...), true)
	code, out, _ := f.compare()
	first, _, _ := strings.Cut(out, "\n")
	if code != 3 || !strings.HasPrefix(first, "Check first: people who are in two groups were not checked: the policy has 1 pair of subjects") ||
		!strings.Contains(first, "more than 1 questions") || !strings.Contains(first, "can lose a login where the two disagree") ||
		strings.Contains(out, "Safe to switch") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	// With the pairs asked, the same list is where a login stops.
	maxPairAsks = old
	code, out, _ = f.compare()
	if code != 3 || !strings.HasPrefix(out, "Don't switch yet: logins would stop on 3 devices.") || !strings.Contains(out, "people who are in both g1 and g2") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

// Nothing about the devices' kinds changes, so there is nothing to ask for, and many groups do not stop a list from being safe.
func TestCompareStaysSafeWhenNoKindOfDeviceChangesThoughPairsAreTooMany(t *testing.T) {
	old := maxPairAsks
	maxPairAsks = 1
	defer func() { maxPairAsks = old }()
	pol := reviewerPairs(", max_privilege: readonly, attributes: {arista_eos: [\"priv-lvl*1\"]}")
	f := newCmpFixtureWith(t, pol, cmpDevices(cmpAt(1, 3, "arista_eos", "za: yes")...), cmpDevices(cmpAt(1, 3, "arista_eos", "za: yes, rack: 4")...), true)
	code, out, _ := f.compare()
	if code != 0 || !strings.HasPrefix(out, "Safe to switch") || !strings.Contains(out, "3 devices have new or changed attributes (rack); no rule in your policy treats them differently") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

const ceiling1 = ", max_privilege: readonly, attributes: {arista_eos: [\"priv-lvl*1\"]}"

var (
	pairCur  = cmpDevices(cmpAt(1, 3, "arista_eos", "za: yes")...)
	pairNext = cmpDevices(cmpAt(1, 3, "arista_eos", "za: yes, zz: yes")...)
)

// Two workloads in two workload groups lose their login together, as two groups of people do.
func TestCompareAsksForWorkloadsInTwoWorkloadGroups(t *testing.T) {
	f := newCmpFixtureWith(t, reviewerPairsOf("workload_group", "", "w1", "w2", ceiling1), pairCur, pairNext, true)
	code, out, errOut := f.compare()
	if code != 3 || !strings.HasPrefix(out, "Don't switch yet: logins would stop on 3 devices.") || !strings.Contains(out, "workloads that are in both w1 and w2") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
}

// Nobody is both a workload and a person: a group of people next to a workload group is not a pair.
func TestCompareDoesNotPairAWorkloadWithAGroupOfPeople(t *testing.T) {
	others := ", {name: p1, group: netops-p, token_ttl: 5m}"
	pol := reviewerPairsOf("workload_group", others, "w1", "w2", ", max_privilege: readonly, attributes: {arista_eos: [\"priv-lvl*1\"]}")
	pol = strings.Replace(pol, "grants: [", "grants: [{subject: p1, scope: a, roles: [r], attributes: {arista_eos: [\"priv-lvl*15\"]}}, "+
		"{subject: p1, scope: m, roles: [r], max_privilege: readonly, attributes: {arista_eos: [\"priv-lvl*1\"]}}, ", 1)
	f := newCmpFixtureWith(t, pol, pairCur, pairNext, true)
	_, out, _ := f.compare()
	if strings.Contains(out, "p1 and w") || strings.Contains(out, "w1 and p1") || strings.Contains(out, "w2 and p1") {
		t.Fatalf("a workload and a group of people are paired:\n%s", out)
	}
}

// A pair that keeps its login and gets other rights is said, though neither group's own rights change.
func TestCompareSaysWhenAPairGetsOtherRights(t *testing.T) {
	f := newCmpFixtureWith(t, reviewerPairs(", attributes: {arista_eos: [\"priv-lvl*1\"]}"), pairCur, pairNext, true)
	code, out, errOut := f.compare()
	if code != 3 || !strings.HasPrefix(out, "Check these changes first: 3 devices would work differently.") || !strings.Contains(out, "other rules for g1 and g2") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
}

// A subject whose name is two others' joined must not take their answer.
func TestComparePairAndASubjectOfTheJoinedNameAreAskedApart(t *testing.T) {
	pol := reviewerPairsOf("group", ", {name: \"ga&gb\", group: netops-c, token_ttl: 5m}", "ga", "gb", ceiling1)
	f := newCmpFixtureWith(t, pol, pairCur, pairNext, true)
	code, out, errOut := f.compare()
	if code != 3 || !strings.HasPrefix(out, "Don't switch yet: logins would stop on 3 devices.") || !strings.Contains(out, "ga and gb") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
}

// Two devices of one class, the first refused by admission (no key group for its address), the second served. Both join a scope with another
// role: the second is reported, and the first's "no login" is not handed to it.
func TestCompareDoesNotGiveAServedDeviceTheAnswerOfARefusedOne(t *testing.T) {
	pol := "platform_set: 1.4.0\nscopes: [{name: all_devices, match: {}}, {name: hq, match: {site: hq}, on_missing: exclude}]\n" +
		"roles: [{name: r, privilege: admin, permit: [\"**\"]}, {name: short, privilege: admin, max_session_age: 5m}]\n" +
		"subjects: [{name: s, principal: [\"user:alice@example.com\"], username: alice, token_ttl: 60s}]\n" +
		"grants: [{subject: s, scope: all_devices, roles: [r]}, {subject: s, scope: hq, roles: [short]}]\n" + cmpKeys
	cur := cmpDevices(cmpPinned("leaf-01", "arista_eos", "172.16.0.1", "attributes: {x: 1}"), cmpPinned("leaf-02", "arista_eos", "10.0.0.2", "attributes: {x: 1}"))
	next := cmpDevices(cmpPinned("leaf-01", "arista_eos", "172.16.0.1", "attributes: {site: hq}"), cmpPinned("leaf-02", "arista_eos", "10.0.0.2", "attributes: {site: hq}"))
	f := newCmpFixtureWith(t, pol, cur, next, true)
	f.write(f.cfg, f.config("inventory_file: "+f.inv+"\n"+"inventory: {max_removed_percent: 100}\n"), 0o600)
	code, out, errOut := f.compare()
	if code != 3 || !strings.HasPrefix(out, "Check these changes first: 1 device would work differently.") || !strings.Contains(out, "leaf-02") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
}

// Not asking for pairs is said in line 1 even where other devices are listed as working differently.
func TestCompareSaysItDidNotAskForPairsBeforeTheCountOfChanges(t *testing.T) {
	old := maxPairAsks
	maxPairAsks = 1
	defer func() { maxPairAsks = old }()
	pol := reviewerPairs(ceiling1)
	next := cmpDevices(append(cmpAt(1, 2, "arista_eos", "za: yes, zz: yes"), cmpAt(3, 3, "cisco_nxos", "za: yes, zz: yes")...)...)
	f := newCmpFixtureWith(t, pol, pairCur, next, true)
	_, out, _ := f.compare()
	if first, _, _ := strings.Cut(out, "\n"); !strings.HasPrefix(first, "Check first: people who are in two groups were not checked") {
		t.Fatalf("%s", out)
	}
}

// threeGroups is the reviewer's: g1 and g2 refuse a person who is in just those two, before and after, g3 makes it possible, and the device
// joining zz changes what someone in all three gets.
func threeGroups(cap3 string) string {
	return "platform_set: 1.4.0\nscopes: [{name: a, match: {}}, {name: m, match: {}}, {name: zz, match: {site: hq}, on_missing: exclude}]\n" +
		"roles: [{name: r, privilege: readonly, permit: [\"show **\"]}, {name: op, privilege: operator, permit: [\"show **\"]}]\n" +
		"subjects: [{name: g1, group: ga, token_ttl: 60s}, {name: g2, group: gb, token_ttl: 60s}, {name: g3, group: gc, token_ttl: 60s}]\ngrants:\n" +
		"  - {subject: g1, scope: a, roles: [op], attributes: {arista_eos: [priv-lvl=15]}}\n  - {subject: g1, scope: zz, roles: [op], attributes: {arista_eos: [priv-lvl=15]}}\n" +
		"  - {subject: g2, scope: m, roles: [r], max_privilege: readonly, attributes: {arista_eos: [priv-lvl=1]}}\n" +
		"  - {subject: g3, scope: a, roles: [r], max_privilege: " + cap3 + "}\n" + cmpKeys
}

// A person in all three groups can lose a login, or get priv-lvl 15 for 1, though every pair is refused before and after and so looks unchanged.
// That is not Safe: line 1 says what was not checked.
func TestCompareIsNotSafeForPeopleInThreeGroups(t *testing.T) {
	for _, cap3 := range []string{"operator", "admin"} {
		t.Run("ceiling "+cap3, func(t *testing.T) {
			f := newCmpFixtureWith(t, threeGroups(cap3), cmpDevices(cmpAt(1, 2, "arista_eos", "site: x")...), cmpDevices(cmpAt(1, 2, "arista_eos", "site: hq")...), true)
			code, out, errOut := f.compare()
			first, _, _ := strings.Cut(out, "\n")
			if code != 3 || !strings.HasPrefix(first, "Check first: people who are in both g1 and g2 can't log in, before and after; someone who is in a third group too was not checked") {
				t.Fatalf("exit %d\n%s%s", code, out, errOut)
			}
		})
	}
}

// A policy with no pair that is refused on both sides gets Safe as before.
func TestCompareStaysSafeWithThreeGroupsThatNeverRefuseAPair(t *testing.T) {
	pol := strings.Replace(threeGroups("operator"), "{subject: g2, scope: m, roles: [r], max_privilege: readonly, attributes: {arista_eos: [priv-lvl=1]}}",
		"{subject: g2, scope: m, roles: [r]}", 1)
	pol = strings.ReplaceAll(pol, "attributes: {arista_eos: [priv-lvl=15]}", "attributes: {arista_eos: [priv-lvl=1]}")
	f := newCmpFixtureWith(t, pol, cmpDevices(cmpAt(1, 2, "arista_eos", "site: x")...), cmpDevices(cmpAt(1, 2, "arista_eos", "site: x, rack: 4")...), true)
	code, out, _ := f.compare()
	if code != 0 || !strings.HasPrefix(out, "Safe to switch") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

// Names are cut after three in the text, and every name is given with --all and with --json.
func TestCompareCutsNamesOnlyInTheText(t *testing.T) {
	var devices []string
	for i := 1; i <= 5; i++ {
		devices = append(devices, cmpDev(fmt.Sprintf("leaf-%02d", i), "arista_eos", fmt.Sprintf("10.0.0.%d", i)))
	}
	pol := reviewerPairs(", attributes: {arista_eos: [\"priv-lvl*1\"]}")
	f := newCmpFixtureWith(t, pol, cmpDevices(cmpAt(1, 1, "arista_eos", "za: yes")...), cmpDevices(cmpAt(1, 1, "arista_eos", "za: yes, zz: yes")...), true)
	_ = devices
	_, text, _ := f.compare()
	if !strings.Contains(text, "other rules for g1 and g2") {
		t.Fatalf("%s", text)
	}
	c := &comparison{}
	names := []string{"a", "b", "c", "d", "e"}
	if got := c.listed(names); got != "a, b, c and 2 more" {
		t.Errorf("text: %q", got)
	}
	for _, c := range []*comparison{{all: true}, {asJSON: true}} {
		if got := c.listed(names); got != "a, b, c, d, e" {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// With no third group in the policy, nobody can be in a third one: the same two refused groups give no warning.
func TestCompareDoesNotGuardForAThirdGroupThatIsNotThere(t *testing.T) {
	pol := strings.Replace(threeGroups("operator"), ", {name: g3, group: gc, token_ttl: 60s}", "", 1)
	pol = strings.Replace(pol, "  - {subject: g3, scope: a, roles: [r], max_privilege: operator}\n", "", 1)
	f := newCmpFixtureWith(t, pol, cmpDevices(cmpAt(1, 2, "arista_eos", "site: x")...), cmpDevices(cmpAt(1, 2, "arista_eos", "site: hq")...), true)
	_, out, _ := f.compare()
	if strings.Contains(out, "third group") {
		t.Fatalf("%s", out)
	}
}

// storeServiceList is what port49d stored the last time it took a list: the service's first one, as the service gives it now.
func (f *cmpFixture) storeServiceList() {
	f.t.Helper()
	c, err := inventory.NewClient(f.url, f.ca, f.cert, f.key)
	if err != nil {
		f.t.Fatal(err)
	}
	raw, _, _, err := c.Bundle(context.Background(), "")
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(filepath.Join(f.state, "bundle.json"), string(raw), 0o600)
}

func (f *cmpFixture) useService() {
	f.write(f.cfg, f.config("inventory:\n  service:\n    url: "+f.url+"\n    ca_file: "+f.ca+"\n    tls_cert_file: "+f.cert+
		"\n    tls_key_file: "+f.key+"\n    verify_key_files: ["+f.pub+"]\n    state_dir: "+f.state+"\n"), 0o600)
}

// A list that drops 5 of 20 devices is refused by port49d unless a person approved them in the service, as the reload judges it: compare
// says so in both cases, and for the one it does not accept it names the setting that agrees with the refusal.
func TestCompareJudgesApprovedRemovalsAsAReloadDoes(t *testing.T) {
	// Not approved: the service lets them through (its limit is off), and port49d refuses.
	f := newCmpFixture(t, cmpDevices(cmpRange(1, 20)...), cmpDevices(cmpRange(1, 20)...), true)
	f.storeServiceList()
	f.source(cmpDevices(cmpRange(1, 15)...))
	f.useService()
	code, out, errOut := f.compare("--json")
	if code != 3 || !strings.Contains(out, `"accepted": false`) || !strings.Contains(out, "inventory.max_removed_percent") {
		t.Fatalf("not approved: exit %d\n%s%s", code, out, errOut)
	}
	// Approved: the service holds them, a person approves them, and the list it publishes carries the approval.
	f = newCmpFixture(t, cmpDevices(cmpRange(1, 20)...), cmpDevices(cmpRange(1, 20)...), true)
	f.syncer.MaxRemovedPercent = 10
	f.storeServiceList()
	f.write(f.src, cmpDevices(cmpRange(1, 15)...), 0o644)
	held := f.syncer.Sync(context.Background(), "api")
	if held.HeldID == "" || len(held.HeldRemovals) != 5 {
		t.Fatalf("the service should hold 5: %+v", held)
	}
	time.Sleep(10 * time.Millisecond)
	if done, err := f.syncer.Approve(context.Background(), "user:alice@example.com", held.HeldID, nil); err != nil || len(done.ApprovedRemovals) != 5 {
		t.Fatalf("approve: %v %+v", err, done)
	}
	f.useService()
	code, out, errOut = f.compare("--json")
	if !strings.Contains(out, `"accepted": true`) {
		t.Fatalf("approved: exit %d\n%s%s", code, out, errOut)
	}
}

// The list that port49d has in force is confirmed by a reload, not judged: compare says so and exits as for a safe list, though the same
// list is not later than itself.
func TestCompareSaysWhenPort49dAlreadyUsesThisList(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpRange(1, 20)...), cmpDevices(cmpRange(1, 20)...), true)
	f.storeServiceList()
	f.useService()
	code, out, errOut := f.compare()
	if first, _, _ := strings.Cut(out, "\n"); code != 0 || first != "port49d already uses this list; nothing would change." {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if strings.Contains(out, "restored") || strings.Contains(out, "would refuse") {
		t.Errorf("%s", out)
	}
	if code, out, _ = f.compare("--json"); code != 0 || !strings.Contains(out, `"accepted": true`) || !strings.Contains(out, `"verdict": "safe"`) {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// port49d has this very list, but the policy of the next start can't be known: it is not safe, it needs a look first.
func TestCompareOfTheListPort49dHasIsNotSafeWhenThePolicyOfTheNextStartIsUnknown(t *testing.T) {
	f := newCmpFixture(t, cmpDevices(cmpRange(1, 20)...), cmpDevices(cmpRange(1, 20)...), true)
	f.storeServiceList()
	f.useService()
	f.write(filepath.Join(f.dir, "acct.jsonl.last_run.json"), "not json", 0o600)
	code, out, _ := f.compare()
	if first, _, _ := strings.Cut(out, "\n"); code != 3 || !strings.HasPrefix(first, "Check first: ") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}
