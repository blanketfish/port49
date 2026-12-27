//go:build lab

package lab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/sot"
	"github.com/blanketfish/port49/internal/synccmd"
	"github.com/prometheus/client_golang/prometheus"
)

const sitesPolicy = `
platform_set: 1.0.0
scopes:
  - {name: all_devices, match: {}}
  - {name: dc1_room, match: {site: dc1, location: %s}, on_missing: exclude}
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, identity: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
keys:
  dc1: {current: {version: 1, secret_ref: "file:/etc/port49/keys/dc1-v1"}}
  net: {current: {version: 1, secret_ref: "file:/etc/port49/keys/net-v1"}}
key_groups:
  - {match: {attributes: {site: dc1}}, key_ref: dc1}
  - {match: {cidr: 10.0.0.0/8}, key_ref: net}
`

// TestSitesEndToEnd reads a stack that `run.sh <stack> sites` seeded with this branch's connector and service: the devices as they are
// read, a dry run, one real publish, and what port49d decides from the bundle. It writes tests/lab/logs/sites-<stack>-e2e.txt, which
// the results note quotes.
func TestSitesEndToEnd(t *testing.T) {
	stack, product := os.Getenv("L32_STACK"), os.Getenv("L32_PRODUCT")
	token, url, ca := os.Getenv("L27_TOKEN"), os.Getenv("L32_HOST_URL"), os.Getenv("L32_CA")
	if stack == "" || token == "" || url == "" {
		t.Skip("run.sh <stack> sites sets the stack")
	}
	var report bytes.Buffer
	say := func(f string, a ...any) { fmt.Fprintf(&report, f+"\n", a...) }
	defer func() {
		path := filepath.Join("logs", "sites-"+stack+"-e2e.txt")
		_ = os.WriteFile(path, report.Bytes(), 0o644)
	}()

	log := &bytes.Buffer{}
	room := "Room 1"
	if product == "netbox" {
		room = "room-1"
	}
	src, err := sot.New(sot.Config{Name: "lab", Product: product, URL: url, CAFile: ca, Token: sot.NewSecret(token), API: "auto", PageSize: 50,
		Mapping: sot.Mapping{Addresses: sot.Addresses{Primary: true}, Aliases: map[string]string{"eos": "arista_eos"}}, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := src.Fetch(context.Background())
	say("== read with the built-in map (%s), %d devices", stack, len(inv.Devices))
	if err != nil {
		say("error: %v", err)
		t.Fatal(err)
	}
	devs := slices.Clone(inv.Devices)
	slices.SortFunc(devs, func(a, b admission.Device) int { return strings.Compare(a.Name, b.Name) })
	for _, d := range devs {
		var addrs []string
		for _, a := range d.Addresses {
			addrs = append(addrs, a.String())
		}
		say("%-14s site=%-8q location=%-10q ambiguous=%v addresses=%v platform=%s", d.Name, d.Attributes["site"], d.Attributes["location"],
			d.Ambiguous, addrs, d.Platform)
	}
	say("-- what the connector said")
	say("%s", strings.TrimSpace(log.String()))

	// The service, over a real source.
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	pol := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(pol, []byte(fmt.Sprintf(sitesPolicy, room)), 0o600); err != nil {
		t.Fatal(err)
	}
	out := &bytes.Buffer{}
	s := &inventory.Syncer{Sources: []inventory.Source{src}, Bounds: map[string]int{"lab": 50}, Default: 50, MaxConnectionChanges: 50,
		PolicyFile: pol, Key: key,
		State:   inventory.State{Dir: filepath.Join(dir, "state"), MirrorDir: filepath.Join(dir, "mirror"), Keep: 8},
		Metrics: inventory.NewMetrics(prometheus.NewRegistry()), Now: time.Now, Log: out}
	if err := os.MkdirAll(s.State.MirrorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	say("\n== port49-inventory sync --dry-run")
	var printed bytes.Buffer
	synccmd.PrintResult(&printed, s.Preview(context.Background()), true)
	say("%s", strings.TrimSpace(printed.String()))
	say("\n== one real sync")
	printed.Reset()
	res := s.Sync(context.Background(), "lab")
	synccmd.PrintResult(&printed, res, false)
	say("%s", strings.TrimSpace(printed.String()))
	say("-- the service's log\n%s", strings.TrimSpace(out.String()))
	if res.Outcome != "published" {
		t.Logf("not published: %s", res.Reason)
		return
	}

	// What port49d decides from the document, which it reads itself.
	cur := s.Current()
	_, opened, err := bundle.Open(cur.Raw, []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(pol)
	p, err := bundle.Parse(raw, opened, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	say("\n== what port49d decides from bundle %d", cur.Doc.Sequence)
	for _, d := range opened.Devices {
		r, _ := p.Admitted(d.Name)
		verdict := "key " + r.KeyRef
		if r.Refused != "" {
			verdict = "REFUSED (" + r.Refusal + "): " + r.Refused
		}
		say("%-14s site=%-8q ambiguous=%v  %s", d.Name, d.Attributes["site"], d.Ambiguous, verdict)
	}
	_ = netip.Addr{}
}
