//go:build linux

package port49d

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/advice"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/testpki"
)

// productionStderr is stderr as a process starts with it, before a test swaps it.
var productionStderr = stderr

func TestEveryLineOfAProcessIsRedacted(t *testing.T) {
	if _, ok := productionStderr.(*platform.LineRedactor); !ok {
		t.Fatalf("stderr is %T: a secret quoted in a new line would reach the log", productionStderr)
	}
	// The log package's lines too, in either process.
	was := log.Writer()
	defer log.SetOutput(was)
	for name, start := range map[string]func([]string) int{"port49d": Main, "port49-broker": BrokerMain} {
		log.SetOutput(io.Discard)
		if code := start([]string{"--version"}); code != 0 || log.Writer() != stderr {
			t.Errorf("%s: exit %d, and log writes to %T", name, code, log.Writer())
		}
	}
}

// The generic_platform record and the line beside it hide a secret in a platform's and a device's name, by a
// built-in pattern in both and by the policy's own pattern in the line.
func TestASecretInAPlatformsNameIsHiddenInItsRecordAndItsLine(t *testing.T) {
	secret, _ := pasted(t)
	own := secret[:len(secret)-6] + "own"
	var out syncBuffer
	e, o := stderr, stdout
	defer func() { stderr, stdout = e, o }()
	log := &syncBuffer{}
	stderr, stdout = redacted(&out), log
	policy := minimalPolicy + "platforms:\n  arista_eos:\n    redact: [{match: ['**'], after: wifi-pass}]\n"
	cfg := writeRunConfigWith(t, brokerConfig(t, policy).Broker, "devices:\n"+
		"  - {name: 'sw1 password "+secret+"', platform: 'x \"snmp-server community "+secret+"\"', addresses: [127.0.0.1]}\n"+
		"  - {name: sw2, platform: 'y wifi-pass "+own+"', addresses: [127.0.0.2]}\n"+
		"key_groups:\n  - {match: {cidr: 127.0.0.0/8}, key_ref: k}\n", "")
	_, stop := startDaemon(t, cfg, &out)
	defer stop()
	waitForGeneric(t, log)
	waitFor(t, &out, `port49d: platform "y wifi-pass `)
	if n := len(genericRecords(t, log.String())); n != 2 {
		t.Errorf("%d generic_platform records, want 2", n)
	}
	if strings.Contains(log.String()+out.String(), secret) || strings.Contains(out.String(), own) {
		t.Errorf("a secret is printed:\n%s\n%s", log.String(), out.String())
	}
	if !strings.Contains(log.String(), `"platform":"x \"snmp-server community `+platform.Redacted) {
		t.Errorf("the record does not name the platform:\n%s", log.String())
	}
}

// pasted is a secret made for this run and the ways it is pasted into a name: a command of a device's, quoted or
// bare, behind enough text to be cut, and glued to its keyword.
func pasted(t *testing.T) (secret string, forms map[string]string) {
	t.Helper()
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	secret = "Zq" + hex.EncodeToString(b[:])
	return secret, map[string]string{
		"quoted": `x "snmp-server community ` + secret + `"`,
		"bare":   "enable secret 0 " + secret,
		"long":   strings.Repeat("leaf-", 12) + ` "snmp-server community ` + secret + `"` + strings.Repeat(" rack-", 40),
		"glued":  "password=" + secret,
	}
}

// pasteTree is a tree that names something of every kind: its faulty policy and inventory, verifiers for
// people, workloads and clusters, a CRL, and a platforms: block.
func pasteTree(t *testing.T) *driftTree {
	t.Helper()
	d := newDriftTree(t)
	d.setPolicy(t, func(s string) string {
		return strings.Replace(s, minimalPolicy[:strings.Index(minimalPolicy, "keys:")],
			faultyPolicy[:strings.Index(faultyPolicy, "keys:")], 1) +
			"defaults: {per_login_mfa: {accept: [idp_mfa]}}\nplatforms:\n  acme_os: {based_on: arista_eos}\n"
	})
	d.setInventory(t, strings.Replace(faultyInventory, "\nkey_groups:", `
  - {name: odd1, platform: nokia_srlinux, addresses: [127.0.0.5], attributes: {site: dc1, tier: edge}}
  - {name: acme1, platform: acme_os, addresses: [127.0.0.6]}
key_groups:`, 1))
	issuer := filepath.Join(safeDir(t), "issuer.pem")
	overwrite(t, issuer, string(d.p.ca.PEM()))
	d.setConfig(t, func(s string) string {
		s = strings.Replace(s, "  certificate_status: {disabled: true}\n", "  certificate_status:\n    crls:\n"+
			"      - {name: corp, file: "+issuer+".crl, issuer_file: "+issuer+"}\n  state_dir: "+safeDir(t)+"\n"+
			"  device_identity: {dns_suffixes: [example.net]}\n", 1)
		return strings.Replace(s, "  identity: {humans: [{type: certificate, client_ca_file: "+d.b.ClientCAFile+"}]}\n", "  identity:\n    humans:\n"+
			"      - {type: certificate, client_ca_file: "+d.b.ClientCAFile+"}\n    workloads:\n"+
			"      - {type: k8s, cluster: us_east, issuer: \"https://k8s.invalid\", jwks: \"https://127.0.0.1:1/jwks\", "+
			"audience: port49, namespaces: [backup]}\n", 1)
	})
	return d
}

// pasteFiles are the config, the policy and the inventory of d.
func pasteFiles(t *testing.T, d *driftTree) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(d.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"config": d.cfgPath, "policy": d.b.PolicyFile,
		"inventory": regexp.MustCompile(`(?m)^inventory_file: (\S+)$`).FindStringSubmatch(string(raw))[1]}
}

// startSaid is everything a start of cfgPath writes, its decision log and the error it ends with included.
func startSaid(t *testing.T, cfgPath string) string {
	t.Helper()
	var out syncBuffer
	e, o := stderr, stdout
	defer func() { stderr, stdout = e, o }()
	stderr, stdout = redacted(&out), &out
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfgPath) }()
	ended := time.After(20 * time.Second)
	for {
		select {
		case err := <-done:
			if err != nil {
				sayExit("port49d", err)
			}
			return out.String()
		case <-ended:
			t.Fatalf("the start neither served nor ended:\n%s", out.String())
		case <-time.After(5 * time.Millisecond):
			if strings.Contains(out.String(), "port49d: broker listening on ") {
				cancel()
				ended = time.After(20 * time.Second)
			}
		}
	}
}

func checkSaid(cfgPath string) string {
	var out bytes.Buffer
	checkConfig(cfgPath, config.RoleDaemon, &out)
	return out.String()
}

// A secret pasted into any name, key or value of the three files is in nothing the start or the check writes.
func TestAPastedSecretIsNeverPrinted(t *testing.T) {
	d := pasteTree(t)
	if said := checkSaid(d.cfgPath); !strings.Contains(said, " 0 refusals, ") {
		t.Fatalf("the tree does not start:\n%s", said)
	}
	secret, forms := pasted(t)
	files := pasteFiles(t, d)
	t.Chdir(t.TempDir()) // a path replaced by a name is a relative one, and a start makes a lock beside it
	clean, docs := map[string][]byte{}, map[string]*yaml.Node{}
	var nodes []*yaml.Node
	for name, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		docs[name], clean[name] = &yaml.Node{}, raw
		if err := yaml.Unmarshal(raw, docs[name]); err != nil {
			t.Fatal(err)
		}
		var walk func(n *yaml.Node)
		walk = func(n *yaml.Node) {
			if n.Kind == yaml.ScalarNode {
				nodes = append(nodes, n)
			}
			for _, c := range n.Content {
				walk(c)
			}
		}
		walk(docs[name])
	}
	write := func() {
		for name, doc := range docs {
			raw, err := yaml.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			overwrite(t, files[name], string(raw))
		}
	}
	// Each place alone, which mostly breaks a reference, and each value everywhere it stands, which renames it.
	groups := map[string][]*yaml.Node{}
	var places [][]*yaml.Node
	for _, n := range nodes {
		groups[n.Value] = append(groups[n.Value], n)
		places = append(places, []*yaml.Node{n})
	}
	for _, g := range groups {
		if len(g) > 1 {
			places = append(places, g)
		}
	}
	leaked := map[string]bool{}
	starts := 0
	for _, at := range places {
		was := make([]yaml.Node, len(at))
		for i, n := range at {
			was[i] = *n
		}
		for form, text := range forms {
			for _, n := range at {
				n.Tag, n.Style, n.Value = "!!str", yaml.DoubleQuotedStyle, text
			}
			write()
			said := map[string]string{"check-config": checkSaid(d.cfgPath)}
			if form == "bare" || form == "long" || strings.Contains(said["check-config"], secret) {
				starts++
				said["start"] = startSaid(t, d.cfgPath)
			}
			for who, text := range said {
				for _, l := range strings.Split(text, "\n") {
					if strings.Contains(l, secret) {
						masked := strings.ReplaceAll(l, secret, "<SECRET>")
						if key := who + " " + was[0].Value + " " + form; !leaked[key] {
							leaked[key] = true
							t.Errorf("%s, with %q %s (%d places), says: %.400s", who, was[0].Value, form, len(at), masked)
						}
					}
				}
			}
		}
		for i, n := range at {
			*n = was[i]
		}
	}
	t.Logf("%d places, %d starts", len(places), starts)
	if len(places) < 100 {
		t.Errorf("only %d places: the tree is no longer walked", len(places))
	}
	for name, raw := range clean {
		overwrite(t, files[name], string(raw))
	}
}

// The same in a certificate's subject, which is the CA's text.
func TestASecretInACertificatesSubjectIsNeverPrinted(t *testing.T) {
	now := time.Now()
	secret, forms := pasted(t)
	for form, text := range forms {
		ca, err := testpki.NewCA(text, now.Add(-2*time.Hour), now.Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		d := newDriftTree(t)
		overwrite(t, d.b.ClientCAFile, string(ca.PEM()))
		overwrite(t, d.p.caFile, string(ca.PEM()))
		for who, said := range map[string]string{"check-config": checkSaid(d.cfgPath), "start": startSaid(t, d.cfgPath)} {
			if strings.Contains(said, secret) {
				t.Errorf("%s, %s:\n%s", who, form, strings.ReplaceAll(said, secret, "<SECRET>"))
			}
			if !strings.Contains(said, "expired at") {
				t.Errorf("%s, %s, does not warn:\n%s", who, form, strings.ReplaceAll(said, secret, "<SECRET>"))
			}
		}
	}
}

// An ordinary name of several words prints in full in both, whichever line names it, and an inventory change keeps
// its whole address.
func TestAnOrdinaryNameOfSeveralWordsPrintsInFull(t *testing.T) {
	now := time.Now()
	ca, err := testpki.NewCA("Corp Auth CA", now.Add(-2*time.Hour), now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	d := pasteTree(t)
	overwrite(t, d.b.ClientCAFile, string(ca.PEM()))
	names := map[string]string{"bare": "Building K floor 2", "keyless": "Site C switch 2", "odd1": "Site P rack 4",
		"nokia_srlinux": "Comm Room OS"}
	inventory := pasteFiles(t, d)["inventory"]
	raw, err := os.ReadFile(inventory)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for was, is := range names {
		next := strings.ReplaceAll(text, ": "+was+",", ": '"+is+"',")
		if next == text {
			t.Fatalf("%s is not in the inventory:\n%s", was, text)
		}
		text = next
	}
	overwrite(t, inventory, text)
	for who, said := range map[string]string{"check-config": checkSaid(d.cfgPath), "start": startSaid(t, d.cfgPath)} {
		if !strings.Contains(said, `"CN=Corp Auth CA"`) || !strings.Contains(said, `"Building K floor 2"`) ||
			!strings.Contains(said, `"Comm Room OS"`) || strings.Contains(said, platform.Redacted) {
			t.Errorf("%s:\n%s", who, said)
		}
	}
	const address = "2001:db8:a::1"
	got := hideNames(decision.Record{Device: &decision.Device{Name: address}, Change: &decision.Change{Address: address,
		From: "Building K floor 2", To: address}})
	if got.Change.Address != address || got.Change.To != address || got.Device.Name != address ||
		got.Change.From != "Building K floor 2" {
		t.Errorf("the record holds %+v %+v", got.Device, got.Change)
	}
}

// Ordinary names print in full, and redaction changes nothing a clean or a faulty tree says.
func TestOrdinaryNamesPrintInFull(t *testing.T) {
	d := pasteTree(t)
	said := checkSaid(d.cfgPath) + startSaid(t, d.cfgPath)
	for _, name := range []string{"leaf1", "bare", "keyless", "core.example.net", "odd1", "nokia_srlinux", "netops",
		"spiffe://port49.test/host/ox", "system:serviceaccount:netops:oxidized", "us_east", "backup"} {
		if !strings.Contains(said, name) {
			t.Errorf("%s is not printed:\n%s", name, said)
		}
	}
	if strings.Contains(said, platform.Redacted) {
		t.Errorf("an ordinary line is redacted:\n%s", said)
	}
	if strings.Contains(said, advice.StoreFirst) {
		t.Errorf("the memory store's lines tell someone to check a store:\n%s", said)
	}
}
