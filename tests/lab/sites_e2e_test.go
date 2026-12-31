//go:build lab

package lab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
  - {name: dc1_room, match: {site: dc1, location: %s}, on_missing: exclude}
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
keys:
  dc1: {current: {version: 1, secret_ref: "file:/etc/port49/keys/dc1-v1"}}
  net: {current: {version: 1, secret_ref: "file:/etc/port49/keys/net-v1"}}
key_groups:
  - {match: {attributes: {site: dc1}}, key_ref: dc1}
  - {match: {cidr: 10.0.0.0/8}, key_ref: net}
`

// sitesRename renames the Nautobot location named from that sits under the parent named under, to name, and gives its id. The
// location is found by its id the second time: Nautobot's "display" of a location lags a rename.
func sitesRename(t *testing.T, base, from, under, name string) (id string) {
	t.Helper()
	c := l32Client(t)
	do := func(method, path string, body io.Reader) []byte {
		req, err := http.NewRequest(method, base+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", l32Auth())
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode/100 != 2 {
			t.Fatalf("%s %s: %d", method, path, resp.StatusCode)
		}
		return raw
	}
	var list struct {
		Results []struct {
			ID      string `json:"id"`
			Display string `json:"display"` // "apac → dc1": the parent, then the name
		} `json:"results"`
	}
	if err := json.Unmarshal(do("GET", "/api/dcim/locations/?limit=100&name="+from, nil), &list); err != nil {
		t.Fatal(err)
	}
	if renamed[under+from] != "" {
		do("PATCH", "/api/dcim/locations/"+renamed[under+from]+"/", strings.NewReader(`{"name": "`+name+`"}`))
		return renamed[under+from]
	}
	for _, l := range list.Results {
		if l.Display == under+" → "+from {
			do("PATCH", "/api/dcim/locations/"+l.ID+"/", strings.NewReader(`{"name": "`+name+`"}`))
			renamed[under+name] = l.ID
			renamed[under+from] = l.ID
			return l.ID
		}
	}
	t.Fatalf("no location %s under %s", from, under)
	return ""
}

// renamed is the ids of the locations sitesRename has renamed, by parent and either name.
var renamed = map[string]string{}

// sitesRenameType renames the Nautobot location type from to name.
func sitesRenameType(t *testing.T, base, from, name string) {
	t.Helper()
	c := l32Client(t)
	do := func(method, path string, body io.Reader) []byte {
		req, err := http.NewRequest(method, base+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", l32Auth())
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode/100 != 2 {
			t.Fatalf("%s %s: %d", method, path, resp.StatusCode)
		}
		return raw
	}
	var list struct {
		Results []struct {
			ID string `json:"id"`
		} `json:"results"`
	}
	if err := json.Unmarshal(do("GET", "/api/dcim/location-types/?limit=100&name="+from, nil), &list); err != nil || len(list.Results) != 1 {
		t.Fatalf("location type %s: %v", from, err)
	}
	do("PATCH", "/api/dcim/location-types/"+list.Results[0].ID+"/", strings.NewReader(`{"name": "`+name+`"}`))
}

// TestSitesEndToEnd reads a stack that `run.sh <stack> sites` seeded with this branch's connector and service: the devices as they
// are read, a dry run, one real publish, and what port49d decides from the bundle. On Nautobot the seed has two sites named dc1; the
// run reads that first, then renames one and publishes, then names it dc1 again and shows that the sync fails and the bundle stays.
// It writes tests/lab/logs/sites-<stack>-e2e.txt, which the results note quotes.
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
	s := &inventory.Syncer{Sources: []inventory.Source{src}, MaxRemovedPercent: 50, MaxConnectionChanges: 50,
		PolicyFile: pol, Key: key,
		State:   inventory.State{Dir: filepath.Join(dir, "state"), MirrorDir: filepath.Join(dir, "mirror"), Keep: 8},
		Metrics: inventory.NewMetrics(prometheus.NewRegistry()), Now: time.Now, Log: out}
	if err := os.MkdirAll(s.State.MirrorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dry := func() {
		var printed bytes.Buffer
		synccmd.PrintResult(&printed, s.Preview(context.Background()), true)
		say("%s", strings.TrimSpace(printed.String()))
	}
	live := func() inventory.Result {
		out.Reset()
		var printed bytes.Buffer
		res := s.Sync(context.Background(), "lab")
		synccmd.PrintResult(&printed, res, false)
		say("%s", strings.TrimSpace(printed.String()))
		say("-- the service's log\n%s", strings.TrimSpace(out.String()))
		return res
	}

	if product == "nautobot" {
		say("== 1. as seeded: two sites are named dc1 (one under emea, one under apac)")
		say("-- port49-inventory sync --dry-run")
		dry()
		say("-- a real sync, with nothing published yet")
		if res := live(); res.Outcome != inventory.OutcomeFailed {
			t.Errorf("a shared site name: %+v", res)
		}
		sitesRename(t, url, "dc1", "apac", "dc1-apac")
		say("\n== 2. the one under apac is renamed dc1-apac in Nautobot")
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
		say("%-14s site=%-10q location=%-10q addresses=%v platform=%s", d.Name, d.Attributes["site"], d.Attributes["location"], addrs, d.Platform)
	}
	say("-- what the connector said\n%s", strings.TrimSpace(log.String()))
	say("\n== port49-inventory sync --dry-run")
	dry()
	say("\n== one real sync")
	res := live()
	if res.Outcome != inventory.OutcomePublished {
		t.Fatalf("%+v", res)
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
		say("%-14s site=%-10q  %s", d.Name, d.Attributes["site"], verdict)
	}

	if product == "nautobot" {
		sitesRename(t, url, "dc1-apac", "apac", "dc1")
		say("\n== 3. the site under apac is named dc1 again")
		say("-- port49-inventory sync --dry-run")
		dry()
		say("-- a real sync")
		again := live()
		if again.Outcome != inventory.OutcomeFailed || again.Sequence != cur.Doc.Sequence || !bytes.Equal(s.Current().Raw, cur.Raw) {
			t.Errorf("the bundle in force must stay: %+v", again)
		}
		say("-- the bundle in force is still %d", s.Current().Doc.Sequence)
		sitesRename(t, url, "dc1", "apac", "dc1-apac")

		// The type Site is renamed. The running service and a restarted one both stop, the same way: nothing is remembered.
		sitesRenameType(t, url, "Site", "Campus")
		say("\n== 4. the location type Site is renamed Campus in Nautobot")
		restart := func(m sot.Mapping) *inventory.Syncer {
			fresh, err := sot.New(sot.Config{Name: "lab", Product: product, URL: url, CAFile: ca, Token: sot.NewSecret(token), API: "auto", PageSize: 50,
				Mapping: m, Log: &bytes.Buffer{}})
			if err != nil {
				t.Fatal(err)
			}
			r := &inventory.Syncer{Sources: []inventory.Source{fresh}, MaxRemovedPercent: 50, MaxConnectionChanges: 50,
				PolicyFile: pol, Key: key, State: s.State, Metrics: inventory.NewMetrics(prometheus.NewRegistry()), Now: time.Now, Log: out}
			if err := r.Restore(context.Background()); err != nil {
				t.Fatal(err)
			}
			return r
		}
		try := func(r *inventory.Syncer, label string, want string) inventory.Result {
			var printed bytes.Buffer
			say("-- %s: port49-inventory sync --dry-run", label)
			synccmd.PrintResult(&printed, r.Preview(context.Background()), true)
			say("%s", strings.TrimSpace(printed.String()))
			printed.Reset()
			say("-- %s: a real sync", label)
			res := r.Sync(context.Background(), "e2e")
			synccmd.PrintResult(&printed, res, false)
			say("%s", strings.TrimSpace(printed.String()))
			if want != "" && res.Outcome != want {
				t.Errorf("%s: %+v", label, res)
			}
			return res
		}
		base := sot.Mapping{Addresses: sot.Addresses{Primary: true}, Aliases: map[string]string{"eos": "arista_eos"}}
		try(s, "the running service", inventory.OutcomeFailed)
		try(restart(base), "after a restart", inventory.OutcomeFailed)
		say("-- the bundle in force is still %d", s.Current().Doc.Sequence)

		// The line the message gives, written, and then the other one.
		written := base
		written.Map = map[string]string{"site": "location_type.Campus"}
		say("\n== 5. the line from the message is written: site: location_type.Campus")
		w := restart(written)
		try(w, "site: location_type.Campus", "")
		none := base
		none.Map = map[string]string{"site": sot.NoAttribute}
		say("\n== 6. the other line, for a policy that names no site: site: none")
		rn := restart(none)
		// The devices that lose the site wait for approval and keep it in the bundle, over the limit of 50 percent.
		if res := try(rn, "site: none", inventory.OutcomePublished); !strings.Contains(res.HeldSummary, "12 devices wait for approval") {
			t.Errorf("site: none: 12 devices must wait for approval: %+v", res)
		}
		rn.MaxRemovedPercent = 100
		// The limit is off, but a change of a device's key waits for approval at any limit.
		if res := try(rn, "site: none, the limit at 100", inventory.OutcomePublished); !strings.Contains(res.HeldSummary, "key dc1 → net: 5 devices") {
			t.Errorf("site: none, the limit at 100: the 5 devices whose key changes must wait: %+v", res)
		}
		sitesRenameType(t, url, "Campus", "Site")
	}
}
