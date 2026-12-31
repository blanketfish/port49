//go:build lab

package lab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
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
	"github.com/blanketfish/port49/internal/termstyle"
	"github.com/prometheus/client_golang/prometheus"
)

// removalsRow is the register row this session measures. L109 is a proposal: the owner of the register rules on the number.
const removalsRow = "L109"

const removalsClaim = "A source of truth that loses more devices than safety.max_removed_percent allows keeps those devices as they were, " +
	"and everything else in the sync goes through: a new device arrives, an approval by ID lets exactly the listed devices go (all, or " +
	"only those named with --device), a device that disappeared after the list was shown waits under a new ID that the old one cannot " +
	"approve, and a device that is back in the source stays. A source that answers with no device, and one that refuses the token, " +
	"fail as reads and remove nothing."

const removalsPolicy = `
platform_set: 1.4.0
scopes:
  - {name: all_devices, match: {}}
  - {name: tenanted, match: {tenant: lab-removals}, on_missing: exclude}
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
keys:
  dc1: {current: {version: 1, secret_ref: "file:/etc/port49/keys/dc1-v1"}}
key_groups:
  - {match: {attributes: {site: dc1}}, key_ref: dc1}
`

var (
	removalsDeletable = regexp.MustCompile(`^leaf-[0-9]{3}$`)
	removalsCreatable = regexp.MustCompile(`^leaf-2[0-9]{2}$|^leaf-[0-9]{3}$`)
	removalsIDShape   = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// removalsGuardDelete refuses a delete of anything but one of the run's own seeded devices, leaf-002 to leaf-999 (never leaf-01, which the
// seed's other objects hang on), and removalsGuardCreate a create of anything but those names or the new ones, leaf-200 to leaf-299.
func removalsGuardDelete(name string) error {
	if !removalsDeletable.MatchString(name) {
		return fmt.Errorf("the session deletes only the run's own seeded devices (leaf-002 and up), and %q is not one", name)
	}
	return nil
}

func removalsGuardCreate(name string) error {
	if !removalsCreatable.MatchString(name) {
		return fmt.Errorf("the session creates only devices named leaf-NNN, and %q is not one", name)
	}
	return nil
}

// removalsGuardURL refuses a stack that is not on this host: the session deletes devices.
func removalsGuardURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() != "127.0.0.1" {
		return fmt.Errorf("the session works only on a stack on 127.0.0.1, and L33_DIRECT_URL is not one")
	}
	return nil
}

// removalsPaths are where a session of stack writes, under the repository root top: the folder of the session text, and the note.
func removalsPaths(top, stack string) (dir, note string) {
	return filepath.Join(top, "tests", "lab", "sot", "removals", stack), filepath.Join(top, "tests", "lab", "results", removalsRow+"-"+stack+".md")
}

// removalsLeaks is how many of values, each at least 8 characters, are in text. A value that is shorter is no credential.
func removalsLeaks(text string, values []string) int {
	n := 0
	for _, v := range values {
		if len(v) >= 8 && strings.Contains(text, v) {
			n++
		}
	}
	return n
}

// removalsComposeImage is the image and tag of the product in a compose file.
func removalsComposeImage(compose, product string) (image, version string) {
	marker := "/netboxcommunity/netbox:"
	if product == "nautobot" {
		marker = "/networktocode/nautobot:"
	}
	for _, line := range strings.Split(compose, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "image:") || !strings.Contains(line, marker) {
			continue
		}
		image = strings.Fields(strings.TrimPrefix(line, "image:"))[0]
		rest := image[strings.Index(image, marker)+len(marker):]
		version, _, _ = strings.Cut(rest, "@")
		return image, strings.TrimPrefix(version, "v")
	}
	return "", ""
}

// removalsTenant is the tenant that the two-reasons step gives three devices: the attribute that the lab policy's scope "tenanted" reads, and
// so one that a device can lose. A tenant is optional on a device in NetBox and in Nautobot, and the same call sets and clears it.
const removalsTenant = "lab-removals"

// removalsMap is what the session adds to the profile's built-in map: the tenant, as each product spells its path (NetBox slug, Nautobot name).
func removalsMap(product string) map[string]string {
	if product == "nautobot" {
		return map[string]string{"tenant": "tenant.name"}
	}
	return map[string]string{"tenant": "tenant.slug"}
}

// removalsRowCount is how many rows of a printed waiting list are the row of device: the word of its kind, the device, and then its platform.
// The lines below the list, and the list of what an approval did, are not rows.
func removalsRowCount(text, device string) int {
	return len(regexp.MustCompile(`(?m)^  [a-z][a-z ]*[a-z] +`+regexp.QuoteMeta(device)+`  `).FindAllString(text, -1))
}

// removalsEnsureTenant is the id of the session's tenant, made if it is not there.
func removalsEnsureTenant(a *sotAdmin) (any, error) {
	if t, err := a.first("/api/tenancy/tenants/?name=" + url.QueryEscape(removalsTenant)); err == nil {
		return t["id"], nil
	}
	_, m, err := a.call("POST", "/api/tenancy/tenants/", map[string]any{"name": removalsTenant, "slug": removalsTenant})
	if err != nil {
		return nil, err
	}
	return m["id"], nil
}

// removalsDropTenant takes the tenant off the devices and deletes it. Errors are for the session text only: it runs again on a stack that
// is half restored, so a missing object is no failure.
func removalsDropTenant(a *sotAdmin, devices []string, say func(string, ...any)) {
	for _, name := range devices {
		if d, err := a.first("/api/dcim/devices/?name=" + url.QueryEscape(name)); err == nil {
			if err := a.patchDevice(d["id"], map[string]any{"tenant": nil}); err != nil {
				say("-- clearing the tenant of %s: %v", name, err)
			}
		}
	}
	if t, err := a.first("/api/tenancy/tenants/?name=" + url.QueryEscape(removalsTenant)); err == nil {
		if _, _, err := a.call("DELETE", fmt.Sprintf("/api/tenancy/tenants/%v/", t["id"]), nil); err != nil {
			say("-- deleting the tenant: %v", err)
		}
	}
}

// removalsDropAddress takes the address that addPrimary gave name away again: the primary address first, then the interface and the address.
func removalsDropAddress(a *sotAdmin, name, addr string, say func(string, ...any)) {
	d, err := a.first("/api/dcim/devices/?name=" + url.QueryEscape(name))
	if err != nil {
		return
	}
	if err := a.patchDevice(d["id"], map[string]any{"primary_ip4": nil}); err != nil {
		say("-- clearing the primary address of %s: %v", name, err)
	}
	if itf, err := a.first(fmt.Sprintf("/api/dcim/interfaces/?device_id=%v&name=Management1", d["id"])); err == nil {
		if _, _, err := a.call("DELETE", fmt.Sprintf("/api/dcim/interfaces/%v/", itf["id"]), nil); err != nil {
			say("-- deleting the interface of %s: %v", name, err)
		}
	}
	if ip, err := a.first("/api/ipam/ip-addresses/?address=" + url.QueryEscape(addr)); err == nil {
		if _, _, err := a.call("DELETE", fmt.Sprintf("/api/ipam/ip-addresses/%v/", ip["id"]), nil); err != nil {
			say("-- deleting the address %s: %v", addr, err)
		}
	}
}

// removalsStep is one thing the session checks.
type removalsStep struct {
	Title, Want, Saw string
	Pass             bool
}

// removalsNote is the results note, in the form of the L107 notes.
func removalsNote(row, stack, product, image, version, compose, date string, steps []removalsStep) string {
	name := map[string]string{"netbox": "NetBox", "nautobot": "Nautobot"}[product]
	passed := 0
	for _, s := range steps {
		if s.Pass {
			passed++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s — %s\n\n", row, name)
	fmt.Fprintf(&b, "- **Date measured:** %s\n- **Product and version:** %s **%s**\n- **Image:** `%s`\n- **Compose file:** `%s`\n", date, name, version, image, compose)
	fmt.Fprintf(&b, "- **Run:** `tests/lab/sot/run.sh %s removals`\n", stack)
	fmt.Fprintf(&b, "- **Capture pointer (the session as it printed, tool output, not edited):** `tests/lab/sot/removals/%s/session.txt`\n", stack)
	fmt.Fprintf(&b, "- **Status:** %d of %d checks passed on %s. The register row's Status (spec §15, row %s) is edited when the row is closed.\n\n", passed, len(steps), date, row)
	fmt.Fprintf(&b, "## Claim\n\n%s\n\n## Observation\n\n| check | what must be seen | what was seen | |\n|---|---|---|---|\n", removalsClaim)
	for _, s := range steps {
		mark := "ok"
		if !s.Pass {
			mark = "FAILED"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", s.Title, removalsCell(s.Want), removalsCell(s.Saw), mark)
	}
	b.WriteString("\n### Not measured\n\n- A token with fewer permissions than a wrong one (L99's limits session records what each permission hides).\n" +
		"- A source of truth with every device deleted: an empty answer is made with a status filter that no device has.\n" +
		"- port49d and the brokers reading the list: the unit tests and the shape tests cover that; here the signed list is opened and judged by `bundle.Open` and `bundle.CheckFrom` at a limit of 0.\n")
	return b.String()
}

func removalsCell(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(s), "|", "/"), "\n", " ")
}

// TestRemovalsEndToEnd is the session `run.sh <stack> removals`: 120 devices are seeded, the service reads them, and devices are deleted
// and put back through the stack's own API while the service's limit is 2%.
func TestRemovalsEndToEnd(t *testing.T) {
	stack, product := os.Getenv("L32_STACK"), os.Getenv("L32_PRODUCT")
	token, hostURL, ca := os.Getenv("L27_TOKEN"), os.Getenv("L32_HOST_URL"), os.Getenv("L32_CA")
	if stack == "" || token == "" || hostURL == "" || os.Getenv("L33_DIRECT_URL") == "" {
		t.Skip("run.sh <stack> removals sets the stack")
	}
	if err := removalsGuardURL(os.Getenv("L33_DIRECT_URL")); err != nil {
		t.Fatal(err)
	}
	admin := newSoTAdmin(t)
	var steps []removalsStep
	var session bytes.Buffer
	say := func(f string, a ...any) { fmt.Fprintf(&session, f+"\n", a...) }
	check := func(title, want string, pass bool, saw string, args ...any) bool {
		saw = fmt.Sprintf(saw, args...)
		steps = append(steps, removalsStep{title, want, saw, pass})
		verdict := "ok"
		if !pass {
			verdict = "FAILED"
			t.Errorf("%s. It should have been: %s. It was: %s", title, want, saw)
		}
		say("-- %s: %s (%s)", title, verdict, saw)
		return pass
	}
	secrets := []string{}
	for _, k := range []string{"L27_TOKEN", "L27_DB_PASSWORD", "L27_SECRET_KEY", "L27_ADMIN_PASSWORD", "L27_API_KEY", "L27_API_TOKEN", "L27_TOKEN_PEPPER"} {
		secrets = append(secrets, os.Getenv(k))
	}
	top, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		compose := "tests/lab/sot/compose/" + stack + ".yml"
		raw, _ := os.ReadFile(filepath.Join(top, compose))
		image, version := removalsComposeImage(string(raw), product)
		note := removalsNote(removalsRow, stack, product, image, version, compose, time.Now().UTC().Format("2006-01-02"), steps)
		if n := removalsLeaks(session.String()+note, secrets); n != 0 {
			t.Errorf("the session or its note holds %d credential(s) of this run; neither is written", n)
			return
		}
		dir, notePath := removalsPaths(top, stack)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Error(err)
			return
		}
		if err := os.WriteFile(filepath.Join(dir, "session.txt"), session.Bytes(), 0o644); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(notePath, []byte(note), 0o644); err != nil {
			t.Error(err)
		}
	}()

	// The source of truth, as the service reads it, and the service on a private state folder.
	out := &bytes.Buffer{}
	newSource := func(token string, filter sot.Filter) *sot.Source {
		src, err := sot.New(sot.Config{Name: "lab", Product: product, URL: hostURL, CAFile: ca, Token: sot.NewSecret(token), API: "auto", PageSize: 50,
			Mapping: sot.Mapping{Map: removalsMap(product), Addresses: sot.Addresses{Primary: true}, Aliases: map[string]string{"eos": "arista_eos"}, Filter: filter}, Log: &bytes.Buffer{}})
		if err != nil {
			t.Fatal(err)
		}
		return src
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	pol := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(pol, []byte(removalsPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	state := inventory.State{Dir: filepath.Join(dir, "state"), MirrorDir: filepath.Join(dir, "mirror"), Keep: 16}
	if err := os.MkdirAll(state.MirrorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	service := func(src inventory.Source) *inventory.Syncer {
		return &inventory.Syncer{Sources: []inventory.Source{src}, MaxRemovedPercent: 2, MaxConnectionChanges: 50, PolicyFile: pol, Key: key,
			State: state, Metrics: inventory.NewMetrics(prometheus.NewRegistry()), Now: time.Now, Log: out}
	}
	s := service(newSource(token, sot.Filter{}))
	ctx := context.Background()
	print := func(res inventory.Result, full bool) (string, int) {
		var b bytes.Buffer
		code := synccmd.PrintResultAs(&b, res, full, "port49-inventory sync", termstyle.Style{})
		return strings.TrimSpace(b.String()), code
	}
	live := func(label string) inventory.Result {
		out.Reset()
		res := s.Sync(ctx, "lab")
		text, code := print(res, false)
		say("\n== %s: port49-inventory sync (exit %d)\n%s\n-- the service's log\n%s", label, code, text, strings.TrimSpace(out.String()))
		return res
	}
	names := func(removals []inventory.HeldRemoval) []string {
		var n []string
		for _, r := range removals {
			n = append(n, r.Device)
		}
		slices.Sort(n)
		return n
	}
	served := func(name string) bool {
		return slices.ContainsFunc(s.Current().Inv.Devices, func(d admission.Device) bool { return d.Name == name })
	}
	ids := map[string]any{} // the ids of the devices deleted, to find them again
	// The source is put back as it was seeded, whatever happens, so that a second run on the same stack passes: what this run deleted
	// is made again, what it made is deleted, every status is active, and the tenant and the addresses of the steps below are gone.
	moved := []string{}
	fixtureAddr := map[string]string{"leaf-002": "10.88.0.2/32", "leaf-003": "10.89.0.3/32", "leaf-004": "10.89.0.4/32", "leaf-005": "10.89.0.5/32"}
	tenanted := []string{"leaf-003", "leaf-004", "leaf-005"}
	defer func() {
		for _, name := range moved {
			if d, err := admin.first("/api/dcim/devices/?name=" + url.QueryEscape(name)); err == nil {
				if err := admin.patchDevice(d["id"], map[string]any{"status": admin.statusWord("active")}); err != nil {
					say("-- putting %s back to active: %v", name, err)
				}
			}
		}
		for _, name := range slices.Sorted(maps.Keys(fixtureAddr)) {
			removalsDropAddress(admin, name, fixtureAddr[name], say)
		}
		removalsDropTenant(admin, tenanted, say)
		for name := range ids {
			if _, err := admin.first("/api/dcim/devices/?name=" + url.QueryEscape(name)); err != nil {
				if _, err := admin.createDevice(name); err != nil {
					say("-- making %s again: %v", name, err)
				}
			}
		}
		if d, err := admin.first("/api/dcim/devices/?name=leaf-201"); err == nil {
			if err := admin.deleteDevice(d["id"]); err != nil {
				say("-- deleting leaf-201: %v", err)
			}
		}
	}()
	deleteDevice := func(name string) {
		if err := removalsGuardDelete(name); err != nil {
			t.Fatal(err)
		}
		d, err := admin.first("/api/dcim/devices/?name=" + url.QueryEscape(name))
		if err != nil {
			t.Fatalf("looking for %s before deleting it: %v", name, err)
		}
		if err := admin.deleteDevice(d["id"]); err != nil {
			t.Fatalf("deleting %s: %v", name, err)
		}
		ids[name] = d["id"]
		say("-- deleted %s in %s through its API", name, stack)
	}
	createDevice := func(name string) {
		if err := removalsGuardCreate(name); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.createDevice(name); err != nil {
			t.Fatalf("creating %s: %v", name, err)
		}
		say("-- created %s in %s through its API", name, stack)
	}
	lastCode, lastText := 0, ""
	approve := func(id string, devices ...string) (inventory.Result, error) {
		res, err := s.Approve(ctx, "lab:removals", id, devices)
		if err != nil {
			// The command prints the refusal, and no result.
			say("\n== port49-inventory sync --approve %s %v (exit 1)\n%v", id, devices, err)
			return res, err
		}
		var b bytes.Buffer
		code := synccmd.PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
		say("\n== port49-inventory sync --approve %s %v (exit %d)\n%s", id, devices, code, strings.TrimSpace(b.String()))
		lastCode, lastText = code, b.String()
		return res, err
	}
	say("%s on %s, the service's limit is 2%% of a source's devices", removalsRow, stack)

	// 1. The first list.
	first := live("the first sync")
	n := len(s.Current().Doc.Sources["lab"])
	if !check("the first sync publishes the whole fleet", "published, bundle 1, 100 devices or more", first.Outcome == inventory.OutcomePublished &&
		first.Sequence == 1 && n >= 100, "outcome %s, bundle %d, %d devices", first.Outcome, first.Sequence, n) {
		t.FailNow()
	}

	// 2. Three devices go: a dry run says so and exits 1.
	gone := []string{"leaf-110", "leaf-111", "leaf-112"}
	for _, g := range gone {
		deleteDevice(g)
	}
	dry := s.Preview(ctx)
	dryText, dryCode := print(dry, true)
	say("\n== port49-inventory sync --dry-run (exit %d)\n%s", dryCode, dryText)
	id1 := dry.HeldID
	check("a dry run names the three removals and exits 1", "dry run, Waiting for approval: 3 devices, no longer in lab, an ID, exit 1, no bundle published",
		dry.DryRun && slices.Equal(names(dry.HeldRemovals), gone) && removalsIDShape.MatchString(id1) && dryCode == 1 &&
			strings.Contains(dryText, "Waiting for approval: 3 devices") && strings.Contains(dryText, "no longer in lab") &&
			strings.Contains(dryText, "Right?         port49-inventory sync --approve "+id1) && s.Current().Doc.Sequence == 1,
		"held %v, id %q, exit %d, bundle %d", names(dry.HeldRemovals), id1, dryCode, s.Current().Doc.Sequence)

	// 3. A real sync goes through, serves the three as they were, and says so once.
	res := live("a sync with three removals over the limit")
	_, code := print(res, false)
	saidFirst := strings.Count(out.String(), " for approval (list "+id1+")")
	again := live("the same sync again")
	check("a plain sync leaves them waiting and ends well", "no refusal, exit 0, the same three waiting under the dry run's ID, all three still served",
		res.Outcome != inventory.OutcomeRefused && res.Outcome != inventory.OutcomeFailed && code == 0 && slices.Equal(names(res.HeldRemovals), gone) &&
			res.HeldID == id1 && served("leaf-110") && served("leaf-111") && served("leaf-112"),
		"outcome %s, exit %d, held %v, id %q, served %v %v %v", res.Outcome, code, names(res.HeldRemovals), res.HeldID, served("leaf-110"), served("leaf-111"), served("leaf-112"))
	check("the service says it once", "the log of the first sync has the line with the ID, the second sync is unchanged and says nothing new",
		saidFirst == 1 && again.Outcome == inventory.OutcomeUnchanged && again.HeldID == id1 && !strings.Contains(out.String(), " for approval (list "),
		"line %d times, then outcome %s, id %q", saidFirst, again.Outcome, again.HeldID)

	// 4. A device that is new while removals wait goes through.
	createDevice("leaf-201")
	res = live("a new device while removals wait")
	check("a new device gets through while removals wait", "leaf-201 is served, the three still wait under the same ID",
		served("leaf-201") && slices.Equal(names(res.HeldRemovals), gone) && res.HeldID == id1,
		"leaf-201 served %v, held %v, id %q", served("leaf-201"), names(res.HeldRemovals), res.HeldID)

	// 5. One removal approved alone.
	res, err = approve(id1, "leaf-110")
	cur := s.Current()
	_, _, openErr := bundle.Open(cur.Raw, []ed25519.PublicKey{pub})
	id2 := res.HeldID
	check("one removal is approved alone with --device", "leaf-110 goes and the other two stay served under a new ID, the signed list opens and names leaf-110 as removed at its own time",
		err == nil && !served("leaf-110") && served("leaf-111") && served("leaf-112") && slices.Equal(names(res.HeldRemovals), []string{"leaf-111", "leaf-112"}) &&
			id2 != id1 && openErr == nil && len(cur.Doc.ApprovedRemovals) == 1 && cur.Doc.ApprovedRemovals[0].Device == "leaf-110" &&
			cur.Doc.ApprovedRemovals[0].How == bundle.Removed && cur.Doc.ApprovedRemovals[0].At.Equal(cur.Doc.PublishedAt),
		"error %v, held %v, id %q, signed %v", err, names(res.HeldRemovals), id2, cur.Doc.ApprovedRemovals)

	// 6. One more disappears between the look and the approval.
	deleteDevice("leaf-113")
	beforeSix := s.Current()
	res, err = approve(id2)
	cur = s.Current()
	id3 := res.HeldID
	check("a device that disappeared after the list was shown waits under a new ID", "leaf-111 and leaf-112 go, leaf-113 is still served and waits alone under another ID",
		err == nil && !served("leaf-111") && !served("leaf-112") && served("leaf-113") && slices.Equal(names(res.HeldRemovals), []string{"leaf-113"}) && id3 != id2,
		"error %v, held %v, id %q", err, names(res.HeldRemovals), id3)
	rawNow := slices.Clone(s.Current().Raw)
	for _, old := range []struct{ label, id string }{{"the ID that was shown before the approval", id2}, {"the first list's ID", id1}} {
		res, err = approve(old.id)
		check(old.label+" approves nothing", "it says the devices are already gone and exits 0, leaf-113 still served and waiting under its own ID, the bundle in force unchanged",
			err == nil && res.Approval == inventory.ApprovalGone && lastCode == 0 && served("leaf-113") && res.HeldID == id3 && bytes.Equal(s.Current().Raw, rawNow),
			"error %v, approval %q, exit %d, leaf-113 served %v, bundle unchanged %v", err, res.Approval, lastCode, served("leaf-113"), bytes.Equal(s.Current().Raw, rawNow))
		_, err = approve(old.id, "leaf-113")
		check(old.label+" cannot name the new device", "refused: the device is not on that list, the bundle in force unchanged",
			errors.Is(err, inventory.ErrNotOnList) && served("leaf-113") && bytes.Equal(s.Current().Raw, rawNow),
			"error %v, leaf-113 served %v, bundle unchanged %v", err, served("leaf-113"), bytes.Equal(s.Current().Raw, rawNow))
	}

	// What a port49d at a limit of 0 does with the list that took leaf-111 and leaf-112 out: it takes it only because they are named.
	oldP, newP := mustPolicy(t, beforeSix.Inv), mustPolicy(t, cur.Inv)
	without := bundle.CheckFrom(oldP, newP, 0, "fix the source of truth", nil, time.Now())
	with := bundle.CheckFrom(oldP, newP, 0, "fix the source of truth", cur.Doc.ApprovedSince(beforeSix.Doc.PublishedAt), time.Now())
	check("port49d at a limit of 0 takes the list only because it names the devices", "refused without the names, taken with them",
		without != nil && with == nil, "without the names refused %v, with them taken %v", without != nil, with == nil)

	// 7. A device that is back stays.
	createDevice("leaf-113")
	res, err = approve(id3)
	check("a device that is back in the source stays", "leaf-113 is served, nothing waits, the approval says it is back", err == nil && served("leaf-113") &&
		len(res.HeldRemovals) == 0 && slices.Contains(res.Back, "leaf-113"), "error %v, back %v, waiting %v", err, res.Back, names(res.HeldRemovals))

	// Several small removals within an hour add up. Two are under the limit and go; the third, a minute later, is over it with them.
	deleteDevice("leaf-118")
	deleteDevice("leaf-119")
	res = live("two small removals, under the limit")
	check("two small removals under the limit go through", "leaf-118 and leaf-119 are gone, nothing waits",
		!served("leaf-118") && !served("leaf-119") && len(res.HeldRemovals) == 0, "leaf-118 served %v, leaf-119 served %v, waiting %v",
		served("leaf-118"), served("leaf-119"), names(res.HeldRemovals))
	deleteDevice("leaf-120")
	res = live("a third removal in the same hour")
	check("a third small removal in the same hour waits, because they add up", "leaf-120 is still served and waits for approval, with a limit line",
		served("leaf-120") && slices.Equal(names(res.HeldRemovals), []string{"leaf-120"}) && res.HeldID != "",
		"leaf-120 served %v, waiting %v", served("leaf-120"), names(res.HeldRemovals))
	res, err = approve(res.HeldID)
	check("the last waiting removal is approved, so nothing waits in the steps after it", "leaf-120 goes, nothing waits",
		err == nil && !served("leaf-120") && len(res.HeldRemovals) == 0, "error %v, leaf-120 served %v, waiting %v", err, served("leaf-120"), names(res.HeldRemovals))

	// 8. A source that answers with no device is a failed read.
	rawBefore := slices.Clone(s.Current().Raw)
	empty := service(newSource(token, sot.Filter{Status: []string{"offline"}}))
	if err := empty.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	res = empty.Sync(ctx, "lab")
	text, _ := print(res, false)
	say("\n== a source that answers with no device\n%s", text)
	check("a source that answers with no device fails as a read", "failed, the reason says it answered with no device, the bundle in force is unchanged, nothing waits",
		res.Outcome == inventory.OutcomeFailed && strings.Contains(res.Reason, "answered with no device") && bytes.Equal(empty.Current().Raw, rawBefore) && len(res.HeldRemovals) == 0,
		"outcome %s, bundle unchanged %v", res.Outcome, bytes.Equal(empty.Current().Raw, rawBefore))

	// 9. A token that the source refuses is a failed read.
	wrong := service(newSource("lab-wrong-token-0000", sot.Filter{}))
	if err := wrong.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	res = wrong.Sync(ctx, "lab")
	text, _ = print(res, false)
	say("\n== a token that the source refuses\n%s", text)
	check("a token that the source refuses fails as a read", "failed, the bundle in force is unchanged, nothing removed",
		res.Outcome == inventory.OutcomeFailed && bytes.Equal(wrong.Current().Raw, rawBefore) && len(res.HeldRemovals) == 0,
		"outcome %s, bundle unchanged %v", res.Outcome, bytes.Equal(wrong.Current().Raw, rawBefore))

	// 10. Two reasons on one device. Three devices get a tenant, which the policy's scope reads, and an address; then they lose both at once.
	// They are one row each, the one approval lets both reasons through, and what is in force is what the source gives.
	tenantID, err := removalsEnsureTenant(admin)
	if err != nil {
		t.Fatalf("making the tenant: %v", err)
	}
	for i, name := range tenanted {
		d, err := admin.first("/api/dcim/devices/?name=" + url.QueryEscape(name))
		if err != nil {
			t.Fatalf("looking for %s: %v", name, err)
		}
		if err := admin.patchDevice(d["id"], map[string]any{"tenant": tenantID}); err != nil {
			t.Fatalf("giving %s a tenant: %v", name, err)
		}
		if err := admin.addPrimary(d["id"], fmt.Sprintf("10.89.0.%d/32", i+3)); err != nil {
			t.Fatalf("giving %s an address: %v", name, err)
		}
	}
	res = live("three devices get a tenant and an address")
	withBoth := 0
	for _, d := range s.Current().Inv.Devices {
		if slices.Contains(tenanted, d.Name) && len(d.Addresses) == 1 && d.Attributes["tenant"] == removalsTenant {
			withBoth++
		}
	}
	check("three devices with a tenant and an address are served", "published or unchanged, nothing waits, all three served with the address and the tenant attribute",
		(res.Outcome == inventory.OutcomePublished || res.Outcome == inventory.OutcomeUnchanged) && len(res.HeldRemovals) == 0 && withBoth == 3,
		"outcome %s, waiting %v, %d of 3 with both", res.Outcome, names(res.HeldRemovals), withBoth)
	for _, name := range tenanted {
		d, err := admin.first("/api/dcim/devices/?name=" + url.QueryEscape(name))
		if err != nil {
			t.Fatalf("looking for %s: %v", name, err)
		}
		if err := admin.patchDevice(d["id"], map[string]any{"tenant": nil, "primary_ip4": nil}); err != nil {
			t.Fatalf("taking the tenant and the address of %s: %v", name, err)
		}
	}
	res = live("three devices lose their tenant and their address")
	twoText, _ := print(res, true)
	reasonsOK := len(res.HeldRemovals) == 3
	rowsOK := true
	for _, r := range res.HeldRemovals {
		reasonsOK = reasonsOK && slices.Equal(r.Reasons, []string{bundle.NoAddress, inventory.AttributeLost}) && r.Note == inventory.NoteOver
		rowsOK = rowsOK && removalsRowCount(twoText, r.Device) == 1
	}
	twoID := res.HeldID
	atWait := 0
	for _, d := range s.Current().Inv.Devices {
		if slices.Contains(tenanted, d.Name) && len(d.Addresses) == 1 && d.Attributes["tenant"] == removalsTenant {
			atWait++
		}
	}
	check("a device with two reasons is one row, and says both", "three devices, each with no_address and attribute_lost, one row each, the count says devices, the log says 3 devices, all three still as they were",
		slices.Equal(names(res.HeldRemovals), tenanted) && reasonsOK && rowsOK && strings.Contains(twoText, "Waiting for approval: 3 devices") &&
			strings.Contains(twoText, "has no address any more") && strings.Contains(twoText, "lost an attribute that the policy uses") &&
			strings.Contains(out.String(), "3 devices wait for approval") && atWait == 3 && removalsIDShape.MatchString(twoID),
		"waiting %v, reasons ok %v, one row each %v, %d of 3 still as they were", names(res.HeldRemovals), reasonsOK, rowsOK, atWait)
	rawTwo := slices.Clone(s.Current().Raw)
	res, err = approve(twoID)
	cur = s.Current()
	allBoth, inForceOK := len(res.ApprovedRemovals) == 3, true
	for _, r := range res.ApprovedRemovals {
		allBoth = allBoth && slices.Equal(r.Reasons, []string{bundle.NoAddress, inventory.AttributeLost})
	}
	for _, d := range cur.Inv.Devices {
		if slices.Contains(tenanted, d.Name) && (len(d.Addresses) != 0 || d.Attributes["tenant"] != "") {
			inForceOK = false
		}
	}
	signed := 0
	for _, a := range cur.Doc.ApprovedRemovals {
		if slices.Contains(tenanted, a.Device) && a.How == bundle.NoAddress {
			signed++
		}
	}
	check("one approval lets both reasons of each device through as shown", "approved, three devices, nothing waits, the record in force is the source's (no address, no tenant), the signed list names each with no_address, no \"change the device now\"",
		err == nil && res.Approval == inventory.ApprovalDone && allBoth && len(res.HeldRemovals) == 0 && inForceOK && signed == 3 &&
			strings.Contains(lastText, "Approved: 3 devices") && !strings.Contains(lastText, "change the device now") && lastCode == 0,
		"error %v, approval %q, %d approved, all with both reasons %v, waiting %v, in force as the source gives %v, %d signed, exit %d",
		err, res.Approval, len(res.ApprovedRemovals), allBoth, names(res.HeldRemovals), inForceOK, signed, lastCode)
	rawDone := slices.Clone(cur.Raw)
	res, err = approve(twoID)
	check("the same list again approves nothing", "no device approved, nothing waits, the bundle in force unchanged",
		err == nil && len(res.ApprovedRemovals) == 0 && len(res.HeldRemovals) == 0 && bytes.Equal(s.Current().Raw, rawDone) && !bytes.Equal(rawTwo, rawDone),
		"error %v, %d approved, waiting %v, bundle unchanged %v", err, len(res.ApprovedRemovals), names(res.HeldRemovals), bytes.Equal(s.Current().Raw, rawDone))
	for _, name := range tenanted { // the source as it was seeded
		removalsDropAddress(admin, name, fixtureAddr[name], say)
	}
	removalsDropTenant(admin, tenanted, say)

	// All devices move to a second source: the first answers with no device, and the second has every one of them. leaf-002 moves with
	// another address than it had, so it waits: it is the one row, with the new source named, and what an approval lets through is said first.
	names2 := func(inv []admission.Device) (out []string) {
		for _, d := range inv {
			out = append(out, d.Name)
		}
		slices.Sort(out)
		return out
	}
	was := names2(s.Current().Inv.Devices)
	readsWith := func(name, status, token string) *sot.Source {
		src, err := sot.New(sot.Config{Name: name, Product: product, URL: hostURL, CAFile: ca, Token: sot.NewSecret(token), API: "auto", PageSize: 50,
			Mapping: sot.Mapping{Map: removalsMap(product), Addresses: sot.Addresses{Primary: true}, Aliases: map[string]string{"eos": "arista_eos"},
				Filter: sot.Filter{Status: []string{status}}}, Log: &bytes.Buffer{}})
		if err != nil {
			t.Fatal(err)
		}
		return src
	}
	readsOnly := func(name string, status string) *sot.Source { return readsWith(name, status, token) }
	// Both sources read the stack, one for the active devices and one for the offline ones, so a device moves when its status does.
	before := service(readsOnly("lab", "active"))
	if err := before.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	if res := before.Sync(ctx, "lab"); res.Outcome == inventory.OutcomeFailed || res.Outcome == inventory.OutcomeRefused {
		t.Fatalf("the source that reads the active devices: %s", res.Reason)
	}
	for _, name := range was {
		// Every device moves, leaf-01 too (its status only changes), so that the first source answers with no device at all.
		d, err := admin.first("/api/dcim/devices/?name=" + url.QueryEscape(name))
		if err != nil {
			say("-- %s is not in the source, so it does not move", name)
			continue
		}
		if name == "leaf-002" { // this one moves with another address than it had, so it must wait
			if err := admin.addPrimary(d["id"], fixtureAddr[name]); err != nil {
				t.Fatalf("giving %s an address: %v", name, err)
			}
		}
		moved = append(moved, name)
		if err := admin.patchDevice(d["id"], map[string]any{"status": admin.statusWord("offline")}); err != nil {
			t.Fatalf("moving %s: %v", name, err)
		}
	}
	say("-- every device has status offline in %s now", stack)
	moveService := func(a, b *sot.Source) *inventory.Syncer {
		sv := &inventory.Syncer{Sources: []inventory.Source{a, b}, MaxRemovedPercent: 2, MaxConnectionChanges: 50,
			PolicyFile: pol, Key: key, State: state, Metrics: inventory.NewMetrics(prometheus.NewRegistry()), Now: time.Now, Log: out}
		if err := sv.Restore(ctx); err != nil {
			t.Fatal(err)
		}
		return sv
	}
	two := moveService(readsOnly("lab", "active"), readsOnly("lab2", "offline"))
	out.Reset()
	res = two.Sync(ctx, "lab")
	text, code = print(res, false)
	say("\n== all devices move to a second source: port49-inventory sync (exit %d)\n%s\n-- the service's log\n%s", code, text, strings.TrimSpace(out.String()))
	now2 := names2(two.Current().Inv.Devices)
	check("all devices that move to a second source stay, and the one with another address waits", "published or unchanged, only leaf-002 waits (it would come from lab2 instead of lab, with another address), every device that was in force still is",
		(res.Outcome == inventory.OutcomePublished || res.Outcome == inventory.OutcomeUnchanged) && slices.Equal(names(res.HeldRemovals), []string{"leaf-002"}) &&
			res.HeldRemovals[0].Has(inventory.ReasonMoved) && res.HeldRemovals[0].Has(inventory.ReasonAddress) && slices.Equal(was, now2),
		"outcome %s, waiting %v, %d devices before and %d after, reason %q", res.Outcome, names(res.HeldRemovals), len(was), len(now2), res.Reason)
	moveID := res.HeldID
	var e inventory.HeldRemoval
	if len(res.HeldRemovals) == 1 {
		e = res.HeldRemovals[0]
	}
	curTwo := two.Current()
	check("the moved device is one row, with both sources, its change, and the source to undo it in", "one row for leaf-002, 1 device, from lab to lab2, the change to its new address, \"Undo it in lab2.\", the log says 1 device, no \"change the device now\", still under lab in the list in force",
		removalsRowCount(text, "leaf-002") == 1 && strings.Contains(text, "Waiting for approval: 1 device") && e.Source == "lab" && e.To == "lab2" &&
			strings.Contains(e.Change, "→ 10.88.0.2") && strings.Contains(text, "Undo it in lab2.") && !strings.Contains(text, "change the device now") &&
			strings.Contains(out.String(), "1 device waits for approval") && slices.Contains(curTwo.Doc.Sources["lab"], "leaf-002") && !slices.Contains(curTwo.Doc.Sources["lab2"], "leaf-002"),
		"rows %d, source %q, to %q, change %q, in lab %v, in lab2 %v", removalsRowCount(text, "leaf-002"), e.Source, e.To, e.Change,
		slices.Contains(curTwo.Doc.Sources["lab"], "leaf-002"), slices.Contains(curTwo.Doc.Sources["lab2"], "leaf-002"))
	// An approval needs the answers of both sources: with either one unreachable it fails and nothing is half in force.
	rawMove := slices.Clone(curTwo.Raw)
	for _, c := range []struct {
		label string
		sv    *inventory.Syncer
	}{{"lab2 can't be read", moveService(readsOnly("lab", "active"), readsWith("lab2", "offline", "lab-wrong-token-0000"))},
		{"lab can't be read", moveService(readsWith("lab", "active", "lab-wrong-token-0000"), readsOnly("lab2", "offline"))}} {
		got, err := c.sv.Approve(ctx, "lab:removals", moveID, nil)
		say("\n== port49-inventory sync --approve %s, %s (error %v, outcome %s)\n%s", moveID, c.label, err, got.Outcome, got.Reason)
		check("an approval of the move fails when "+c.label, "no approval, the sync fails as a read, the bundle in force unchanged, leaf-002 with its old address",
			err == nil && got.Outcome == inventory.OutcomeFailed && len(got.ApprovedRemovals) == 0 && bytes.Equal(c.sv.Current().Raw, rawMove) &&
				len(devicesOf(c.sv.Current().Inv.Devices, "leaf-002").Addresses) == 0,
			"error %v, outcome %s, %d approved, bundle unchanged %v", err, got.Outcome, len(got.ApprovedRemovals), bytes.Equal(c.sv.Current().Raw, rawMove))
	}
	// The first source answers with no device in this very sync, and the approval goes on, for the device that moved from it.
	two = moveService(readsOnly("lab", "active"), readsOnly("lab2", "offline"))
	out.Reset()
	approved, err := two.Approve(ctx, "lab:removals", moveID, nil)
	var b bytes.Buffer
	approveCode := synccmd.PrintResultAs(&b, approved, false, "port49-inventory sync", termstyle.Style{})
	say("\n== port49-inventory sync --approve %s, lab answers with no device (exit %d)\n%s", moveID, approveCode, strings.TrimSpace(b.String()))
	moveText, curTwo := b.String(), two.Current()
	l2 := devicesOf(curTwo.Inv.Devices, "leaf-002")
	check("the approval of the move goes on while the first source answers with no device", "approved, leaf-002 only, nothing waits, \"Approved: 1 device\", moved leaf-002, one \"change the device now\", leaf-002 in force with 10.88.0.2 under lab2, no signed removal (a move is no removal)",
		err == nil && approved.Approval == inventory.ApprovalDone && slices.Equal(names(approved.ApprovedRemovals), []string{"leaf-002"}) && len(approved.HeldRemovals) == 0 &&
			strings.Contains(moveText, "Approved: 1 device") && regexp.MustCompile(`(?m)^  moved +leaf-002$`).MatchString(moveText) && strings.Count(moveText, "change the device now") == 1 &&
			len(l2.Addresses) == 1 && l2.Addresses[0].String() == "10.88.0.2" && slices.Contains(curTwo.Doc.Sources["lab2"], "leaf-002") && !slices.Contains(curTwo.Doc.Sources["lab"], "leaf-002") &&
			!slices.ContainsFunc(curTwo.Doc.ApprovedRemovals, func(a bundle.ApprovedRemoval) bool { return a.Device == "leaf-002" }) && approveCode == 0,
		"error %v, approval %q, approved %v, waiting %v, leaf-002 has %v, in lab2 %v, exit %d", err, approved.Approval, names(approved.ApprovedRemovals), names(approved.HeldRemovals),
		l2.Addresses, slices.Contains(curTwo.Doc.Sources["lab2"], "leaf-002"), approveCode)
	rawApproved := slices.Clone(curTwo.Raw)
	approved, err = two.Approve(ctx, "lab:removals", moveID, nil)
	check("the same list again approves nothing", "no device approved, nothing waits, the bundle in force unchanged",
		err == nil && len(approved.ApprovedRemovals) == 0 && len(approved.HeldRemovals) == 0 && bytes.Equal(two.Current().Raw, rawApproved),
		"error %v, %d approved, waiting %v, bundle unchanged %v", err, len(approved.ApprovedRemovals), names(approved.HeldRemovals), bytes.Equal(two.Current().Raw, rawApproved))
	// The stack as it was seeded: every status active again, leaf-002 without its address.
	for _, name := range moved {
		if d, err := admin.first("/api/dcim/devices/?name=" + url.QueryEscape(name)); err == nil {
			if err := admin.patchDevice(d["id"], map[string]any{"status": admin.statusWord("active")}); err != nil {
				t.Errorf("putting %s back to active: %v", name, err)
			}
		}
	}
	moved = nil
	removalsDropAddress(admin, "leaf-002", fixtureAddr["leaf-002"], say)

	check("no credential of this run is in the session", "none", removalsLeaks(session.String(), secrets) == 0, "%d found", removalsLeaks(session.String(), secrets))
}

// mustPolicy is the session's policy read over inv.
func mustPolicy(t *testing.T, inv admission.Inventory) *policy.Policy {
	t.Helper()
	p, err := bundle.Parse([]byte(removalsPolicy), inv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// devicesOf is the device called name in devices, the zero value if there is none.
func devicesOf(devices []admission.Device, name string) admission.Device {
	for _, d := range devices {
		if d.Name == name {
			return d
		}
	}
	return admission.Device{}
}
