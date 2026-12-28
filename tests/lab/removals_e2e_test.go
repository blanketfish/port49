//go:build lab

package lab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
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
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, identity: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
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
	b.WriteString("\n### Not measured\n\n- A device with two reasons to wait approved with one command: the seeded devices have no second reason to give, and the unit tests cover it.\n- A token with fewer permissions than a wrong one (L99's limits session records what each permission hides).\n" +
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
			Mapping: sot.Mapping{Addresses: sot.Addresses{Primary: true}, Aliases: map[string]string{"eos": "arista_eos"}, Filter: filter}, Log: &bytes.Buffer{}})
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
	lastCode := 0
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
		lastCode = code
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

	// All devices move to a second source: the first answers with no device, and the second has every one of them.
	names2 := func(inv []admission.Device) (out []string) {
		for _, d := range inv {
			out = append(out, d.Name)
		}
		slices.Sort(out)
		return out
	}
	was := names2(s.Current().Inv.Devices)
	readsOnly := func(name string, status string) *sot.Source {
		src, err := sot.New(sot.Config{Name: name, Product: product, URL: hostURL, CAFile: ca, Token: sot.NewSecret(token), API: "auto", PageSize: 50,
			Mapping: sot.Mapping{Addresses: sot.Addresses{Primary: true}, Aliases: map[string]string{"eos": "arista_eos"}, Filter: sot.Filter{Status: []string{status}}}, Log: &bytes.Buffer{}})
		if err != nil {
			t.Fatal(err)
		}
		return src
	}
	// Both sources read the stack, one for the active devices and one for the offline ones, so a device moves when its status does.
	before := service(readsOnly("lab", "active"))
	if err := before.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	if res := before.Sync(ctx, "lab"); res.Outcome == inventory.OutcomeFailed || res.Outcome == inventory.OutcomeRefused {
		t.Fatalf("the source that reads the active devices: %s", res.Reason)
	}
	for _, name := range was {
		if removalsGuardDelete(name) != nil {
			continue // leaf-01 keeps its status: the seed's other objects hang on it
		}
		d, err := admin.first("/api/dcim/devices/?name=" + url.QueryEscape(name))
		if err != nil {
			t.Fatalf("looking for %s to move it: %v", name, err)
		}
		if name == "leaf-002" { // this one moves with another address than it had, so it must wait
			if err := admin.addPrimary(d["id"], "10.88.0.2/32"); err != nil {
				t.Fatalf("giving %s an address: %v", name, err)
			}
		}
		if err := admin.patchDevice(d["id"], map[string]any{"status": admin.statusWord("offline")}); err != nil {
			t.Fatalf("moving %s: %v", name, err)
		}
	}
	say("-- every seeded device but leaf-01 has status offline in %s now", stack)
	two := &inventory.Syncer{Sources: []inventory.Source{readsOnly("lab", "active"), readsOnly("lab2", "offline")}, MaxRemovedPercent: 2, MaxConnectionChanges: 50,
		PolicyFile: pol, Key: key, State: state, Metrics: inventory.NewMetrics(prometheus.NewRegistry()), Now: time.Now, Log: out}
	if err := two.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	res = two.Sync(ctx, "lab")
	text, code = print(res, false)
	say("\n== all devices but one move to a second source: port49-inventory sync (exit %d)\n%s", code, text)
	now2 := names2(two.Current().Inv.Devices)
	check("all devices that move to a second source stay, and the one with another address waits", "published or unchanged, only leaf-002 waits (it would come from lab2 instead of lab, with another address), every device that was in force still is",
		(res.Outcome == inventory.OutcomePublished || res.Outcome == inventory.OutcomeUnchanged) && slices.Equal(names(res.HeldRemovals), []string{"leaf-002"}) &&
			res.HeldRemovals[0].How == inventory.HowMoved && strings.Contains(res.HeldRemovals[0].Why, "with another address") && slices.Equal(was, now2),
		"outcome %s, waiting %v, %d devices before and %d after, reason %q", res.Outcome, names(res.HeldRemovals), len(was), len(now2), res.Reason)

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
