package inventory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/plainwords"
	"github.com/blanketfish/port49/internal/policy"
)

const syncPolicy = `
platform_set: 1.4.0
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: lab_key}]
`

// memSource is a source a test sets by hand.
type memSource struct {
	name  string
	inv   admission.Inventory
	err   error
	reads int
	took  func() // what a read does to the clock
}

func (m *memSource) Name() string { return m.name }
func (m *memSource) Fetch(context.Context) (admission.Inventory, error) {
	m.reads++
	// Read before took: if that ends the context, the sync goes on without this read, and the test may set the fields again.
	inv, err := m.inv, m.err
	if m.took != nil {
		m.took()
	}
	return inv, err
}

// devices is n arista_eos devices leaf-01..leaf-n at 10.0.0.1.. .
func devices(n int) admission.Inventory {
	var inv admission.Inventory
	for i := 1; i <= n; i++ {
		inv.Devices = append(inv.Devices, admission.Device{Name: fmt.Sprintf("leaf-%02d", i), Platform: "arista_eos",
			Addresses: []netip.Addr{netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})}, Transport: admission.TransportTCP})
	}
	return inv
}

type syncRig struct {
	s   *Syncer
	src *memSource
	out *bytes.Buffer
	pub ed25519.PublicKey
	dir string
}

func newSyncRig(t *testing.T, policyBody string, inv admission.Inventory) *syncRig {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	// 0755 whatever the umask: policy_file is read behind the fence, which
	// refuses a group-writable directory.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	pol := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(pol, []byte(policyBody), 0o600); err != nil {
		t.Fatal(err)
	}
	rig := &syncRig{src: &memSource{name: "a", inv: inv}, out: &bytes.Buffer{}, pub: pub, dir: dir}
	rig.s = rig.syncer(key)
	if err := os.MkdirAll(rig.s.State.MirrorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return rig
}

func (rig *syncRig) syncer(key ed25519.PrivateKey) *Syncer {
	return &Syncer{Sources: []Source{rig.src}, MaxRemovedPercent: 10, MaxConnectionChanges: 3,
		PolicyFile: filepath.Join(rig.dir, "policy.yaml"), Key: key,
		State:   State{Dir: filepath.Join(rig.dir, "state"), MirrorDir: filepath.Join(rig.dir, "mirror"), Keep: 64},
		Metrics: NewMetrics(prometheus.NewRegistry()), Now: time.Now, Log: rig.out}
}

func (rig *syncRig) pubs() []ed25519.PublicKey { return []ed25519.PublicKey{rig.pub} }

func (rig *syncRig) sync(t *testing.T) Result {
	t.Helper()
	return rig.s.Sync(context.Background(), "schedule")
}

func TestTheFirstSyncPublishesBundleOneEverywhere(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	res := rig.sync(t)
	if res.Outcome != "published" || res.Sequence != 1 {
		t.Fatalf("%+v %s", res, rig.out)
	}
	for _, get := range []func([]ed25519.PublicKey) (*Published, error){rig.s.State.Latest, rig.s.State.Mirror} {
		p, err := get(rig.pubs())
		if err != nil || p.Doc.Sequence != 1 || len(p.Inv.Devices) != 3 {
			t.Fatalf("%v %v", p, err)
		}
	}
	if !strings.Contains(rig.out.String(), "port49-inventory: sync (schedule): published bundle 1 (sha256:") ||
		!strings.Contains(rig.out.String(), "): first bundle: +3 device(s); 0 quarantined") {
		t.Fatalf("the line: %s", rig.out)
	}
	if testutil.ToFloat64(rig.s.Metrics.Published) != 1 || testutil.ToFloat64(rig.s.Metrics.Devices) != 3 {
		t.Fatal("metrics")
	}
}

func TestAnUnchangedSyncPublishesNothingAndSaysNothing(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	rig.out.Reset()
	if res := rig.sync(t); res.Outcome != "unchanged" || res.Sequence != 1 || rig.out.Len() != 0 {
		t.Fatalf("%+v %q", res, rig.out)
	}
}

func TestAChangeIsTheNextSequenceAndItsSecurityChangesAreSaid(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	inv := devices(3)
	inv.Devices[0].Addresses = append(inv.Devices[0].Addresses, netip.MustParseAddr("10.66.0.1"))
	rig.src.inv = inv
	res := rig.sync(t)
	if res.Outcome != "published" || res.Sequence != 2 {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(rig.out.String(), "port49-inventory: bundle 2: ! address added leaf-01: 10.66.0.1") {
		t.Fatalf("the security line: %s", rig.out)
	}
}

// Spec §10, "Bounded change per sync": a source that removes more than its bound keeps those devices, as they were, until someone
// approves; the bundle published stays and the list is said once.
func TestASourceOverItsBoundHoldsItsRemovalsOnce(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(10))
	rig.sync(t)
	rig.src.inv = devices(5)
	var id string
	for i := 0; i < 2; i++ {
		res := rig.sync(t)
		// The first sync signs a list that names them; the next has nothing to say.
		if res.Outcome != []string{OutcomePublished, OutcomeUnchanged}[i] || res.Sequence != 2 || len(res.HeldRemovals) != 5 || res.HeldID == "" || (i > 0 && res.HeldID != id) {
			t.Fatalf("%+v", res)
		}
		id = res.HeldID
	}
	out := rig.out.String()
	if strings.Count(out, "5 devices wait for approval (list "+id+"), and logins on them go on: remove leaf-06, leaf-07, leaf-08, leaf-09, leaf-10.") != 1 {
		t.Fatalf("the line: %s", out)
	}
	if testutil.ToFloat64(rig.s.Metrics.SyncRefused) != 0 || testutil.ToFloat64(rig.s.Metrics.DevicesHeld) != 5 {
		t.Fatal("a held removal is no refusal, and counts as 5 devices held")
	}
	// They stay in the bundle in force, with their addresses.
	if len(rig.s.Current().Inv.Devices) != 10 || len(rig.s.Current().Doc.Sources["a"]) != 10 {
		t.Fatalf("not kept: %d devices", len(rig.s.Current().Inv.Devices))
	}
	// A device that is back ends the wait for it; a limit raised lets none of the others through.
	rig.src.inv = devices(6)
	if res := rig.sync(t); len(res.HeldRemovals) != 4 || res.HeldID == id {
		t.Fatalf("%+v", res)
	}
	rig.s.MaxRemovedPercent = 100
	if res := rig.sync(t); res.Outcome != "published" || res.Sequence != 4 || len(res.HeldRemovals) != 0 || rig.s.Current().Doc.Sequence != 4 {
		t.Fatalf("the check off: %+v", res)
	}
}

// Newly refused admission counts as a removal: a source that moves devices
// out of every key group's reach takes them out of service as surely as it
// removes them (pre-flight M1: the source makes them unadmittable).
func TestNewlyRefusedDevicesCountTowardTheBound(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(10))
	rig.sync(t)
	inv := devices(10)
	for i := 0; i < 3; i++ {
		inv.Devices[i].Addresses = []netip.Addr{netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})}
	}
	rig.src.inv = inv
	res := rig.sync(t)
	if len(res.HeldRemovals) != 3 || res.HeldRemovals[0].FirstRemoval() != "refused" || res.HeldRemovals[0].WhyOf("refused") == "" {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(res.HeldSummary, "The first one that the policy refuses: leaf-01") {
		t.Fatalf("the line: %s", res.HeldSummary)
	}
}

// The bound measures what the sources changed. An edit to the service's own
// policy_file changes no daemon's admission (each applies the inventory
// against its own policy, decision 29), so it publishes, unbounded. Do not
// "fix" sync() to bound it: prevPol is parsed under the policy now on purpose.
func TestAServicePolicyEditAlonePublishesUnbounded(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(10))
	rig.sync(t)
	if err := os.WriteFile(rig.s.PolicyFile, []byte(strings.Replace(syncPolicy, "10.0.0.0/8", "10.0.0.0/29", 1)),
		0o600); err != nil {
		t.Fatal(err)
	}
	if res := rig.sync(t); res.Outcome != "published" || res.Sequence != 2 {
		t.Fatalf("%+v %s", res, rig.out)
	}
}

// Pre-flight M2: whatever the syncer publishes, Open accepts; what Open would
// refuse, the syncer leaves out.
func TestWhatTheSyncerPublishesPort49dOpens(t *testing.T) {
	inv := devices(4)
	inv.Devices[1].Transport = "tls "
	inv.Devices[2].Addresses = []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}
	rig := newSyncRig(t, syncPolicy, inv)
	res := rig.sync(t)
	if res.Outcome != "published" || len(res.LeftOut) != 2 {
		t.Fatalf("%+v", res)
	}
	if _, _, err := bundle.Open(rig.s.Current().Raw, rig.pubs()); err != nil {
		t.Fatalf("port49d would refuse what the service published: %v", err)
	}
}

// Pre-flight M6: a signing-key rotation keeps the sequence and the bound —
// the old key is in the new service's verify keys.
func TestASigningKeyRotationKeepsTheSequenceAndTheBound(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(10))
	rig.sync(t)
	_, newKey, _ := ed25519.GenerateKey(rand.Reader)
	rotated := rig.syncer(newKey)
	rotated.VerifyKeys = []ed25519.PublicKey{rig.pub}
	if err := rotated.Restore(context.Background()); err != nil || rotated.Current() == nil || rotated.Current().Doc.Sequence != 1 {
		t.Fatalf("%v %v", rotated.Current(), err)
	}
	rig.src.inv = devices(5)
	if res := rotated.Sync(context.Background(), "startup"); len(res.HeldRemovals) != 5 || len(rotated.Current().Inv.Devices) != 10 {
		t.Fatalf("the bound did not survive the rotation: %+v", res)
	}
	rig.src.inv = devices(11) // the held ones are back, and one is new; the held sync signed the fleet again as 2
	if res := rotated.Sync(context.Background(), "startup"); res.Outcome != "published" || res.Sequence != 3 {
		t.Fatalf("%+v", res)
	}
}

// After a rotation, the first sync that works publishes the same fleet under the new key, so once every port49d holds it
// the old key can leave verify_key_files, and a service restarted without it starts.
func TestARotatedKeySignsTheSameFleetAtTheFirstSync(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	first := rig.sync(t)
	_, newKey, _ := ed25519.GenerateKey(rand.Reader)
	newPub := []ed25519.PublicKey{newKey.Public().(ed25519.PublicKey)}
	rotated := rig.syncer(newKey)
	rotated.VerifyKeys = []ed25519.PublicKey{rig.pub}
	if err := rotated.Restore(context.Background()); err != nil || rotated.Current().Doc.Sequence != 1 {
		t.Fatalf("%v, serving %d", err, rotated.Current().Doc.Sequence)
	}
	if want := "bundle 1 is signed by another key than the signing key " + bundle.KeyIDOf(newPub[0]); !strings.Contains(rig.out.String(), want) ||
		!strings.Contains(rig.out.String(), "keep the old key in every verify_key_files") ||
		!strings.Contains(rig.out.String(), "don't add the old key to port49d again") {
		t.Fatalf("not said: %s", rig.out)
	}
	res := rotated.Sync(context.Background(), "startup")
	if res.Outcome != OutcomePublished || res.Sequence != 2 || res.Bundle != first.Bundle {
		t.Fatalf("%+v", res)
	}
	for what, get := range map[string]func([]ed25519.PublicKey) (*Published, error){"state_dir": rotated.State.Latest,
		"mirror": rotated.State.Mirror} {
		if p, err := get(newPub); err != nil || p.Doc.Sequence != 2 {
			t.Fatalf("%s does not hold bundle 2 under the new key alone: %v %v", what, p, err)
		}
	}
	if !strings.Contains(rig.out.String(), "bundle 2 is the first one signed with the signing key "+bundle.KeyIDOf(newPub[0])+". Before you "+
		"remove the old key from verify_key_files, check that every port49d and broker has taken this bundle") {
		t.Fatalf("not said: %s", rig.out)
	}
	if res := rotated.Sync(context.Background(), "schedule"); res.Outcome != OutcomeUnchanged || res.Sequence != 2 {
		t.Fatalf("a second sync published again: %+v", res)
	}
	// The old key dropped: the service restarts on what it now holds.
	dropped := rig.syncer(newKey)
	if err := dropped.Restore(context.Background()); err != nil || dropped.Current().Doc.Sequence != 2 {
		t.Fatalf("restart without the old key: %v %v", dropped.Current(), err)
	}
}

// The inventory in state_dir may be a backup from before the key was changed. Signed again with today's date, port49d would
// take it, with a device that was removed since. So a sync that fails or is refused signs nothing.
func TestAnOldInventoryIsNotSignedAgainWithoutItsSources(t *testing.T) {
	for name, c := range map[string]struct {
		now     admission.Inventory
		err     error
		outcome string
	}{
		"the source can't be read": {devices(10), errors.New("a is down"), OutcomeFailed},
		"the removals are held":    {devices(5), nil, OutcomePublished},
	} {
		t.Run(name, func(t *testing.T) {
			rig := newSyncRig(t, syncPolicy, devices(10))
			rig.sync(t)
			_, newKey, _ := ed25519.GenerateKey(rand.Reader)
			restored := rig.syncer(newKey)
			restored.VerifyKeys = []ed25519.PublicKey{rig.pub}
			if err := restored.Restore(context.Background()); err != nil {
				t.Fatal(err)
			}
			rig.src.inv, rig.src.err = c.now, c.err
			res := restored.Sync(context.Background(), "startup")
			if c.outcome == OutcomeFailed && (res.Outcome != c.outcome || res.Sequence != 1 || !restored.otherKey(restored.Current())) {
				t.Fatalf("%+v", res)
			}
			// Held, the removals stay in the bundle with the devices as the backup has them, and it is the sync that read the sources.
			if c.outcome == OutcomePublished && (res.Outcome != c.outcome || len(res.HeldRemovals) != 5 || len(restored.Current().Inv.Devices) != 10) {
				t.Fatalf("%+v", res)
			}
		})
	}
}

// Pre-flight M7: a mirror wiped, or once not written, is written again at the
// next sync, whatever the sync found.
func TestAMirrorThatFellBehindIsWrittenAgain(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	os.Remove(filepath.Join(rig.s.State.MirrorDir, "bundle.json"))
	if res := rig.sync(t); res.Outcome != "unchanged" {
		t.Fatalf("%+v", res)
	}
	raw, err := rig.s.State.MirrorRaw()
	if err != nil || !bytes.Equal(raw, rig.s.Current().Raw) {
		t.Fatalf("the mirror was not written again: %v", err)
	}
	if testutil.ToFloat64(rig.s.Metrics.MirrorBehind) != 0 {
		t.Fatal("port49_inventory_mirror_behind is not 0")
	}
}

func TestAnEmptyOrUnadmittedSyncIsRefusedWhateverTheBound(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, admission.Inventory{})
	rig.s.MaxRemovedPercent = 100
	if res := rig.sync(t); res.Outcome != "refused" || !strings.Contains(res.Reason, "name no device") {
		t.Fatalf("empty: %+v", res)
	}
	none := newSyncRig(t, strings.Replace(syncPolicy, "10.0.0.0/8", "192.0.2.0/24", 1), devices(2))
	if res := none.sync(t); res.Outcome != "refused" || !strings.Contains(res.Reason, "admits none of the 2") {
		t.Fatalf("none admitted: %+v", res)
	}
}

func TestAFailingSourceKeepsTheBundleAndIsSaidOnce(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	rig.src.err = errors.New("dial tcp: connection refused")
	for i := 0; i < 3; i++ {
		if res := rig.sync(t); res.Outcome != "failed" || res.Sequence != 1 {
			t.Fatalf("%+v", res)
		}
	}
	if n := strings.Count(rig.out.String(), "sync (schedule) failed; still publishing bundle 1: source a: dial tcp"); n != 1 {
		t.Fatalf("said %d times: %s", n, rig.out)
	}
	if testutil.ToFloat64(rig.s.Metrics.SyncFailing) != 1 {
		t.Fatal("port49_inventory_sync_failing is not 1")
	}
	rig.src.err = nil
	rig.sync(t)
	if testutil.ToFloat64(rig.s.Metrics.SyncFailing) != 0 {
		t.Fatal("port49_inventory_sync_failing stayed 1")
	}
}

// twoSources is a rig with sources a (leaf-01, leaf-02) and b (leaf-b), each synced by name, as cmd/port49-inventory
// does on each one's interval.
func twoSources(t *testing.T) (rig *syncRig, b *memSource, syncOne func(string) Result, failing func() float64) {
	t.Helper()
	rig = newSyncRig(t, syncPolicy, devices(2))
	b = &memSource{name: "b", inv: admission.Inventory{Devices: []admission.Device{{Name: "leaf-b", Platform: "arista_eos",
		Addresses: []netip.Addr{netip.MustParseAddr("10.1.0.1")}, Transport: admission.TransportTCP}}}}
	rig.s.Sources = append(rig.s.Sources, b)
	return rig, b, func(name string) Result { return rig.s.Sync(context.Background(), "schedule", name) },
		func() float64 { return testutil.ToFloat64(rig.s.Metrics.SyncFailing) }
}

// port49_inventory_sync_failing feeds an alert that waits 10 minutes, so another source that works must not clear it,
// and the log names each failing source once.
func TestASourceThatWorksDoesNotHideOneThatFails(t *testing.T) {
	rig, b, syncOne, failing := twoSources(t)
	rig.sync(t)
	rig.out.Reset()
	rig.src.err = errors.New("a is down")
	for range 3 {
		if res := syncOne("a"); res.Outcome != OutcomeFailed || failing() != 1 {
			t.Fatalf("a fails: %+v, the gauge is %v", res, failing())
		}
		if res := syncOne("b"); res.Outcome != OutcomeUnchanged || failing() != 1 {
			t.Fatalf("b works while a fails: %+v, the gauge is %v, want 1", res, failing())
		}
	}
	if got := rig.out.String(); got != "port49-inventory: sync (schedule) failed; still publishing bundle 1: source a: a is down\n" {
		t.Errorf("want a's failure once and nothing else:\n%s", got)
	}

	// b's changes are still published, and that doesn't clear a's failure or say it again.
	b.inv.Devices[0].Addresses = []netip.Addr{netip.MustParseAddr("10.1.0.2")}
	if res := syncOne("b"); res.Outcome != OutcomePublished || failing() != 1 {
		t.Fatalf("b changed: %+v, the gauge is %v", res, failing())
	}
	syncOne("a")
	if n := strings.Count(rig.out.String(), "a is down"); n != 1 {
		t.Errorf("a's failure is said %d times:\n%s", n, rig.out)
	}

	// Both fail, each said once, and the gauge is 0 only when both work.
	b.err = errors.New("b is down")
	for range 2 {
		syncOne("a")
		syncOne("b")
	}
	for _, why := range []string{"source a: a is down", "source b: b is down"} {
		if n := strings.Count(rig.out.String(), why); n != 1 {
			t.Errorf("%q is said %d times:\n%s", why, n, rig.out)
		}
	}
	rig.out.Reset()
	rig.src.err = nil
	if syncOne("a"); failing() != 1 || rig.out.String() != "port49-inventory: source a can be read again\n" {
		t.Errorf("a works, b fails: the gauge is %v; said %q", failing(), rig.out)
	}
	rig.out.Reset()
	b.err = nil
	if syncOne("b"); failing() != 0 || rig.out.String() != "port49-inventory: source b can be read again\n" {
		t.Errorf("both work: the gauge is %v; said %q", failing(), rig.out)
	}
}

// Each reset connection has a local port of its own in its error, and one outage is still one line. Another cause, or
// another server, is said.
func TestAnErrorWithAnotherLocalPortIsTheSameFailure(t *testing.T) {
	rig, _, syncOne, _ := twoSources(t)
	rig.sync(t)
	for _, c := range []struct {
		err  string
		said bool
	}{
		{"Post \"https://netbox/graphql/\": read tcp 10.0.0.5:40001->10.0.0.9:443: read: connection reset by peer", true},
		{"Post \"https://netbox/graphql/\": read tcp 10.0.0.5:40002->10.0.0.9:443: read: connection reset by peer", false},
		{"Post \"https://netbox/graphql/\": read tcp 10.0.0.5:40003->10.0.0.9:443: i/o timeout", true},
		{"Post \"https://netbox/graphql/\": read tcp 10.0.0.5:40004->10.0.0.8:443: i/o timeout", true},
		{"read tcp [2001:db8::5]:40005->[2001:db8::9]:443: i/o timeout", true},
		{"read tcp [2001:db8::5]:40006->[2001:db8::9]:443: i/o timeout", false},
		{"read tcp [fe80::5%eth0]:40007->[fe80::9%eth0]:443: i/o timeout", true},
		{"read tcp [fe80::5%eth0]:40008->[fe80::9%eth0]:443: i/o timeout", false},
		{"lookup netbox on 127.0.0.53:53: read udp 127.0.0.1:40009->127.0.0.53:53: i/o timeout", true},
		{"lookup netbox on 127.0.0.53:53: read udp 127.0.0.1:40010->127.0.0.53:53: i/o timeout", false},
	} {
		rig.out.Reset()
		rig.src.err = errors.New(c.err)
		syncOne("a")
		if said := strings.Contains(rig.out.String(), "source a: "+c.err); said != c.said || !c.said && rig.out.Len() > 0 {
			t.Errorf("%s\nsaid %q, want it said: %v", c.err, rig.out, c.said)
		}
	}
}

// The source that recovers is named whatever the sync does next, and an old refusal isn't said a second time.
func TestASourceThatRecoversIsAlwaysNamed(t *testing.T) {
	for name, change := range map[string]func(rig *syncRig, b *memSource){
		"nothing changed":        func(*syncRig, *memSource) {},
		"a changed":              func(rig *syncRig, _ *memSource) { rig.src.inv = devices(3) },
		"b is refused meanwhile": func(_ *syncRig, b *memSource) { b.inv.Devices[0].Name = "leaf-01" },
	} {
		t.Run(name, func(t *testing.T) {
			rig, b, syncOne, _ := twoSources(t)
			rig.sync(t)
			rig.src.err = errors.New("a is down")
			syncOne("a")
			change(rig, b)
			syncOne("b")
			rig.out.Reset()
			rig.src.err = nil
			syncOne("a")
			got := rig.out.String()
			if !strings.HasPrefix(got, "port49-inventory: source a can be read again\n") || strings.Contains(got, "more than once") {
				t.Errorf("said %q", got)
			}
		})
	}
}

// retryRig is twoSources on a clock the test moves, each source with an interval of an hour, and what was read since the
// last look.
func retryRig(t *testing.T) (rig *syncRig, b *memSource, after func(time.Duration) string) {
	t.Helper()
	rig, b, _, _ = twoSources(t)
	now := time.Now()
	rig.s.Now = func() time.Time { return now }
	rig.s.Intervals = map[string]time.Duration{"a": time.Hour, "b": time.Hour}
	rig.sync(t)
	return rig, b, func(d time.Duration) string {
		now = now.Add(d)
		rig.src.reads, b.reads = 0, 0
		rig.s.Retry(context.Background())
		return strings.Repeat("a", rig.src.reads) + strings.Repeat("b", b.reads)
	}
}

// A failure is read again five minutes later, not at the next interval, so a short one is over before its alert's ten
// minutes are. Only the source that fails is read.
func TestAFailingSourceIsReadAgainSoon(t *testing.T) {
	rig, b, after := retryRig(t)
	if got := after(30 * time.Minute); got != "" {
		t.Fatalf("all is well, and %q was read", got)
	}
	rig.src.err = errors.New("a is down")
	rig.s.Sync(context.Background(), "schedule", "a")
	for _, c := range []struct {
		d    time.Duration
		want string
	}{{4 * time.Minute, ""}, {time.Minute, "a"}, {time.Minute, ""}, {4 * time.Minute, "a"}} {
		if got := after(c.d); got != c.want {
			t.Fatalf("read %q, want %q", got, c.want)
		}
	}
	if n := strings.Count(rig.out.String(), "a is down"); n != 1 {
		t.Errorf("said %d times", n)
	}
	rig.src.err = nil
	if got := after(5 * time.Minute); got != "a" || testutil.ToFloat64(rig.s.Metrics.SyncFailing) != 0 {
		t.Fatalf("a is back: read %q, the gauge is %v", got, testutil.ToFloat64(rig.s.Metrics.SyncFailing))
	}
	if got := after(time.Hour); got != "" {
		t.Errorf("a is well, and %q was read", got)
	}

	// A source with an interval that short is left to its schedule.
	rig.s.Intervals["b"] = 2 * time.Minute
	b.err = errors.New("b is down")
	rig.s.Sync(context.Background(), "schedule", "b")
	if got := after(10 * time.Minute); got != "" {
		t.Errorf("b has an interval of 2m, and %q was read", got)
	}
}

// A refusal is read again as soon: the sources it names, or every one when it names none.
func TestARefusedSourceIsReadAgainSoon(t *testing.T) {
	refused := func(rig *syncRig) bool { return testutil.ToFloat64(rig.s.Metrics.SyncRefused) == 1 }
	syncOne := func(rig *syncRig, name string) { rig.s.Sync(context.Background(), "schedule", name) }

	rig, b, after := retryRig(t) // too many removed: they wait, and both are read again once, since the devices may be in b now
	rig.src.inv = devices(1)
	if syncOne(rig, "a"); len(rig.s.changes.Removals) == 0 {
		t.Fatal("not held")
	}
	if got := after(5 * time.Minute); got != "ab" {
		t.Errorf("over the limit: read %q, want ab", got)
	}
	if got := after(5 * time.Minute); got != "" {
		t.Errorf("the same list again: read %q, want none", got)
	}
	rig.src.inv = devices(2)
	if got := after(5 * time.Minute); got != "" || refused(rig) {
		t.Errorf("a is whole again: read %q, refused %v", got, refused(rig))
	}
	syncOne(rig, "a") // its next read: the held list is one device smaller
	rig.src.inv = devices(10)
	syncOne(rig, "a")
	if len(rig.s.changes.Removals) != 0 {
		t.Fatal("the devices are back, and still held")
	}

	b.inv.Devices[0].Name = "leaf-01" // one name in both: both
	syncOne(rig, "b")
	if got := after(5 * time.Minute); got != "ab" {
		t.Errorf("one name twice: read %q, want ab", got)
	}
	// A source that fails beside it doesn't keep the refused one from being read.
	rig.src.err = errors.New("a is down")
	if got := after(5*time.Minute) + after(time.Minute); got != "ab" {
		t.Errorf("a fails, b is refused: read %q, want ab", got)
	}
	rig.src.err = nil
	b.inv.Devices[0].Name = "leaf-b"
	after(5 * time.Minute)
	if after(5 * time.Minute); refused(rig) {
		t.Error("still refused")
	}

	b.inv.Devices[0].Addresses = rig.src.inv.Devices[0].Addresses // one address twice: no source is named
	if syncOne(rig, "b"); !refused(rig) {
		t.Fatal("not refused")
	}
	if got := after(5 * time.Minute); got != "ab" {
		t.Errorf("one address twice: read %q, want ab", got)
	}
}

// A device that moves from a to b is refused while only a has been read, and the first retry settles it.
func TestADeviceThatMovesBetweenSourcesIsSettledByOneRetry(t *testing.T) {
	rig, b, after := retryRig(t)
	moved := rig.src.inv.Devices[1]
	rig.src.inv = devices(1)
	b.inv.Devices = append(b.inv.Devices, moved)
	if res := rig.s.Sync(context.Background(), "schedule", "a"); len(res.HeldRemovals) != 1 || res.HeldRemovals[0].Device != "leaf-02" {
		t.Fatalf("%+v", res)
	}
	if got := after(5 * time.Minute); got != "ab" || len(rig.s.changes.Removals) != 0 || rig.s.Current().Doc.Sequence != 3 {
		t.Errorf("read %q, bundle %d\n%s", got, rig.s.Current().Doc.Sequence, rig.out)
	}
}

// A source that left the config has too many devices to drop: no other source's answer can mend that, so none is read.
func TestARefusalForASourceOutOfTheConfigReadsNone(t *testing.T) {
	rig, _, after := retryRig(t)
	rig.s.Sources = rig.s.Sources[:1]
	if res := rig.s.Sync(context.Background(), "schedule", "a"); len(res.HeldRemovals) == 0 || res.HeldRemovals[0].Source != "b" {
		t.Fatalf("%+v", res)
	}
	if got := after(5 * time.Minute); got != "a" {
		t.Errorf("read %q: the source that is still configured is read once, and the one that left is not", got)
	}
}

// A read that takes the whole sync_timeout is followed by a pause, so the other sources get their turn.
func TestTheRetryPauseStartsAfterTheRead(t *testing.T) {
	rig, _, after := retryRig(t)
	rig.src.err = errors.New("a is slow")
	rig.src.took = func() { now := rig.s.Now().Add(5 * time.Minute); rig.s.Now = func() time.Time { return now } }
	rig.s.Sync(context.Background(), "schedule", "a")
	rig.src.took = nil
	end := rig.s.Now()
	for _, c := range []struct {
		d    time.Duration
		want string
	}{{30 * time.Second, ""}, {5 * time.Minute, "a"}} {
		rig.s.Now = func() time.Time { return end.Add(c.d) }
		if got := after(0); got != c.want {
			t.Errorf("%s after the read: read %q, want %q", c.d, got, c.want)
		}
	}
}

// A sync that its caller ends after a source recovered says nothing, so the next retry brings the gauge down.
func TestASyncCutShortDoesNotLeaveTheGaugeUp(t *testing.T) {
	rig, b, after := retryRig(t)
	// b failed too, so it is read after a, and the sync is cut short while it hangs.
	rig.src.err, b.err = errors.New("a is down"), errors.New("b is down")
	rig.s.Sync(context.Background(), "schedule", "a")
	rig.s.Sync(context.Background(), "schedule", "b")
	rig.src.err, b.err = nil, nil
	ctx, cancel := context.WithCancel(context.Background())
	rig.s.Sources[1] = cutSource{blockSource{name: "b"}, cancel} // a has answered by then, however slow this machine is
	rig.s.Sync(ctx, "api")
	rig.s.Sources[1] = b
	for n := 1; n > 0; time.Sleep(time.Millisecond) { // b's read ends under the lock, and Retry gives way to whoever holds it
		rig.s.mu.Lock()
		n = len(rig.s.out)
		rig.s.mu.Unlock()
	}
	if testutil.ToFloat64(rig.s.Metrics.SyncFailing) != 1 {
		t.Fatal("the cut-off sync moved the gauge, so this tests nothing")
	}
	if _, bad := rig.s.failing["a"]; bad {
		t.Fatal("a wasn't read before the cut")
	}
	if got := after(5 * time.Minute); got != "b" || testutil.ToFloat64(rig.s.Metrics.SyncFailing) != 0 {
		t.Errorf("read %q, the gauge is %v", got, testutil.ToFloat64(rig.s.Metrics.SyncFailing))
	}
}

// A fault that is no source's is tried again as soon, and no source is read for it.
func TestAPolicyFaultIsTriedAgainSoon(t *testing.T) {
	rig, _, after := retryRig(t)
	good := rig.s.PolicyFile
	rig.s.PolicyFile = filepath.Join(rig.dir, "gone.yaml")
	rig.s.Sync(context.Background(), "schedule", "b")
	rig.s.PolicyFile = good
	if got := after(4 * time.Minute); got != "" || testutil.ToFloat64(rig.s.Metrics.SyncFailing) != 1 {
		t.Fatalf("too soon: read %q", got)
	}
	if got := after(time.Minute); got != "" || testutil.ToFloat64(rig.s.Metrics.SyncFailing) != 0 {
		t.Errorf("read %q, the gauge is %v", got, testutil.ToFloat64(rig.s.Metrics.SyncFailing))
	}
}

// A failure that is no source's is cleared by the next sync that works, and a source's failure outlives it.
func TestAPolicyFaultBesideASourceFault(t *testing.T) {
	rig, _, syncOne, failing := twoSources(t)
	rig.sync(t)
	good := rig.s.PolicyFile
	rig.s.PolicyFile = filepath.Join(rig.dir, "gone.yaml")
	if syncOne("b"); failing() != 1 {
		t.Fatal("no policy file, and the gauge is 0")
	}
	rig.s.PolicyFile = good
	if syncOne("b"); failing() != 0 {
		t.Fatal("the policy file is back, and the gauge is 1")
	}
	rig.src.err = errors.New("a is down")
	syncOne("a")
	rig.s.PolicyFile = filepath.Join(rig.dir, "gone.yaml")
	syncOne("b")
	rig.s.PolicyFile = good
	if syncOne("b"); failing() != 1 {
		t.Fatal("a still fails, and the gauge is 0")
	}
	if want := "the policy and the other sources are as bundle 1 has them again, but the last read of a failed\n"; !strings.HasSuffix(rig.out.String(), want) {
		t.Errorf("want %q last in:\n%s", want, rig.out)
	}
}

// A sync that fails has judged nothing, so it doesn't clear a refusal, whose alert waits 5 minutes.
func TestASourceThatFailsDoesNotHideARefusal(t *testing.T) {
	rig, b, syncOne, failing := twoSources(t)
	rig.sync(t)
	rig.out.Reset()
	b.inv.Devices[0].Name = "leaf-01" // in both sources
	rig.src.err = errors.New("a is down")
	for range 2 {
		for _, name := range []string{"b", "a"} {
			syncOne(name)
			if testutil.ToFloat64(rig.s.Metrics.SyncRefused) != 1 {
				t.Fatalf("after a sync of %s, port49_inventory_sync_refused is 0", name)
			}
		}
		if failing() != 1 {
			t.Fatal("port49_inventory_sync_failing is 0")
		}
	}
	if n := strings.Count(rig.out.String(), "\n"); n != 2 {
		t.Errorf("want the refusal and the failure once each:\n%s", rig.out)
	}
	b.inv.Devices[0].Name, rig.src.err = "leaf-b", nil
	syncOne("b")
	syncOne("a")
	if testutil.ToFloat64(rig.s.Metrics.SyncRefused) != 0 || failing() != 0 {
		t.Error("both are well, and a gauge is 1")
	}
}

// Spec §10: each source syncs on its own interval. A sync of one source
// fetches it alone and rebuilds the bundle with the other's latest fetch.
func TestASyncOfOneSourceKeepsTheOthersLatestFetch(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(2))
	b := &memSource{name: "b", inv: admission.Inventory{Devices: []admission.Device{{Name: "leaf-b",
		Platform: "arista_eos", Addresses: []netip.Addr{netip.MustParseAddr("10.1.0.1")},
		Transport: admission.TransportTCP}}}}
	rig.s.Sources = append(rig.s.Sources, b)
	rig.sync(t)
	rig.src.inv = devices(3) // source a changes, but only b is due
	b.inv.Devices = append(b.inv.Devices, admission.Device{Name: "leaf-b2", Platform: "arista_eos",
		Addresses: []netip.Addr{netip.MustParseAddr("10.1.0.2")}, Transport: admission.TransportTCP})
	res := rig.s.Sync(context.Background(), "schedule", "b")
	if res.Outcome != "published" || len(rig.s.Current().Inv.Devices) != 4 {
		t.Fatalf("%+v: %d devices, want a's two and b's two", res, len(rig.s.Current().Inv.Devices))
	}
	if res := rig.s.Sync(context.Background(), "schedule", "a"); len(rig.s.Current().Inv.Devices) != 5 {
		t.Fatalf("%+v", res)
	}
}

func TestADeviceInTwoSourcesIsRefused(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(2))
	b := devices(2)
	b.Devices[1].Name = "bad name"
	rig.s.Sources = append(rig.s.Sources, &memSource{name: "b", inv: b})
	if res := rig.sync(t); res.Outcome != "refused" || !strings.Contains(res.Reason,
		"leaf-01 (source a, #0; source b, #0)") {
		t.Fatalf("%+v", res)
	}
	// Counted though the sync was refused: every source was read.
	if testutil.ToFloat64(rig.s.Metrics.LeftOut) != 1 {
		t.Fatal("port49_inventory_devices_left_out is not 1")
	}
}

// Decided 10: a device that cannot reach a line safely is left out, said by
// position, and counted; the rest publishes.
func TestAnUnusableDeviceIsLeftOutAndSaidByPosition(t *testing.T) {
	inv := devices(3)
	inv.Devices[1].Name = "leaf\nINJECTED"
	rig := newSyncRig(t, syncPolicy, inv)
	res := rig.sync(t)
	if res.Outcome != "published" || len(res.LeftOut) != 1 || strings.Contains(rig.out.String(), "INJECTED") ||
		!strings.Contains(rig.out.String(), "source a: 1 device is left out") ||
		!strings.Contains(rig.out.String(), ": #1. ") {
		t.Fatalf("%+v %s", res, rig.out)
	}
	if testutil.ToFloat64(rig.s.Metrics.LeftOut) != 1 {
		t.Fatal("port49_inventory_devices_left_out is not 1")
	}
	// The document lists only NameOK names under sources, so port49d opens it.
	doc, _, err := bundle.Open(rig.s.Current().Raw, rig.pubs())
	if err != nil || !slices.Equal(doc.Sources["a"], []string{"leaf-01", "leaf-03"}) {
		t.Fatalf("%v %v", doc.Sources, err)
	}
}

// A restart serves what it published and continues the sequence; a lost
// state_dir continues from the mirror.
func TestARestartContinuesTheSequence(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	rig.src.inv = devices(4)
	rig.sync(t)
	again := rig.syncer(rig.s.Key)
	if err := again.Restore(context.Background()); err != nil || again.Current().Doc.Sequence != 2 {
		t.Fatalf("%v %v", again.Current(), err)
	}
	os.RemoveAll(rig.s.State.Dir)
	lost := rig.syncer(rig.s.Key)
	if err := lost.Restore(context.Background()); err != nil || lost.Current().Doc.Sequence != 2 {
		t.Fatalf("from the mirror: %v %v", lost.Current(), err)
	}
	rig.src.inv = devices(5)
	if res := lost.Sync(context.Background(), "startup"); res.Sequence != 3 {
		t.Fatalf("%+v", res)
	}
}

const unmappedPolicy = `
privilege_levels: [{name: readonly}, {name: operator}, {name: unmapped}, {name: admin}]
platform_set: 1.4.0
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: unmapped, permit: ["show **"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: lab_key}]
`

// Spec §10: a sync the service's policy quarantines a device in publishes,
// and says which, with the cause.
func TestAQuarantinedDeviceIsPublishedAndSaid(t *testing.T) {
	rig := newSyncRig(t, unmappedPolicy, devices(1))
	res := rig.sync(t)
	if res.Outcome != "published" || len(res.Quarantined) != 1 || res.Quarantined[0].Device != "leaf-01" ||
		!strings.Contains(rig.out.String(), "device leaf-01 (arista_eos) is quarantined against the service's policy") {
		t.Fatalf("%+v %s", res, rig.out)
	}
}

// Restore takes the sync lock, so it is safe whenever it is called, not only
// before the first Sync (run under -race).
func TestRestoreIsSafeBesideASync(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	done := make(chan struct{})
	errs := make(chan error, 20)
	go func() {
		defer close(done)
		for i := 0; i < 20; i++ {
			errs <- rig.s.Restore(context.Background())
		}
	}()
	for i := 0; i < 20; i++ {
		rig.sync(t)
	}
	<-done
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// Review Important 1: with state_dir lost and a mirror that does not open
// (here a signing-key rotation without the old key in VerifyKeys), the
// service does not start again at bundle 1, unbounded, over the mirror's
// newer copy: it refuses to start, and the mirror stays.
func TestALostStateDirAndAMirrorThatDoesNotOpenRefuseTheStart(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(4))
	rig.sync(t)
	rig.src.inv.Devices[0].Addresses = append(rig.src.inv.Devices[0].Addresses, netip.MustParseAddr("10.9.0.1"))
	if res := rig.sync(t); res.Sequence != 2 {
		t.Fatalf("%+v", res)
	}
	before, _ := rig.s.State.MirrorRaw()
	if err := os.RemoveAll(rig.s.State.Dir); err != nil {
		t.Fatal(err)
	}
	_, newKey, _ := ed25519.GenerateKey(rand.Reader)
	rotated := rig.syncer(newKey)
	err := rotated.Restore(context.Background())
	mirror := filepath.Join(rig.s.State.MirrorDir, "bundle.json")
	if err == nil || !strings.Contains(err.Error(), mirror) || !strings.Contains(err.Error(), "move it aside") {
		t.Fatalf("the start was not refused: %v", err)
	}
	if strings.Contains(err.Error(), "leaf-0") {
		t.Fatalf("the error quotes the copy: %v", err)
	}
	// Should the service start regardless, the 75% cut is published to
	// state_dir alone: the mirror's newer copy is never written over.
	rig.src.inv = devices(1)
	rotated.Sync(context.Background(), "startup")
	if after, _ := rig.s.State.MirrorRaw(); !bytes.Equal(before, after) {
		t.Fatal("the mirror's bundle 2 was written over")
	}
	if testutil.ToFloat64(rotated.Metrics.MirrorBehind) != 1 {
		t.Fatal("port49_inventory_mirror_behind is not 1")
	}
}

// A mirror that is not there at all is a fresh start, as before.
func TestNoCopyAnywhereIsAFreshStart(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(1))
	if err := rig.s.Restore(context.Background()); err != nil || rig.s.Current() != nil {
		t.Fatalf("%v %v", rig.s.Current(), err)
	}
}

// A bundle the service could not keep is not published.
func TestAFailedSavePublishesNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a read-only directory")
	}
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	if err := os.Chmod(rig.s.State.Dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(rig.s.State.Dir, 0o700) })
	rig.src.inv = devices(4)
	if res := rig.sync(t); res.Outcome != "failed" || res.Sequence != 1 || !strings.Contains(res.Reason, "state_dir") {
		t.Fatalf("%+v", res)
	}
	if rig.s.Current().Doc.Sequence != 1 || testutil.ToFloat64(rig.s.Metrics.Published) != 1 {
		t.Fatal("a bundle not kept was served")
	}
	if p, err := rig.s.State.Mirror(rig.pubs()); err != nil || p.Doc.Sequence != 1 {
		t.Fatalf("the mirror: %v %v", p, err)
	}
}

// A source that fails is not fetched again by another source's sync, and
// its fetch that failed never replaces its last good one.
func TestAFailingSourceKeepsItsLastFetchThroughAnotherSourcesSync(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(2))
	b := &memSource{name: "b", inv: admission.Inventory{Devices: []admission.Device{{Name: "leaf-b",
		Platform: "arista_eos", Addresses: []netip.Addr{netip.MustParseAddr("10.1.0.1")},
		Transport: admission.TransportTCP}}}}
	rig.s.Sources = append(rig.s.Sources, b)
	rig.sync(t)
	b.err = errors.New("dial tcp: connection refused")
	if res := rig.s.Sync(context.Background(), "schedule", "b"); res.Outcome != "failed" {
		t.Fatalf("%+v", res)
	}
	rig.src.inv = devices(3)
	res := rig.s.Sync(context.Background(), "schedule", "a")
	if res.Outcome != "published" || len(rig.s.Current().Inv.Devices) != 4 {
		t.Fatalf("%+v: %d devices, want a's three and b's one", res, len(rig.s.Current().Inv.Devices))
	}
}

// A device newly left out is said even when the bundle is unchanged, once.
func TestADeviceNewlyLeftOutIsSaidOnAnUnchangedSync(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	rig.src.inv.Devices = append(rig.src.inv.Devices, admission.Device{Name: "bad\tname", Platform: "arista_eos",
		Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.9")}, Transport: admission.TransportTCP})
	rig.out.Reset()
	for i := 0; i < 2; i++ {
		if res := rig.sync(t); res.Outcome != "unchanged" {
			t.Fatalf("%+v", res)
		}
	}
	if n := strings.Count(rig.out.String(), "port49-inventory: bundle 1: source a: 1 device is left out"); n != 1 {
		t.Fatalf("said %d times: %q", n, rig.out)
	}
}

// Beside a good state_dir, a mirror that cannot be read does not stop the
// start: the mirror is a copy. It is said, and mirror_behind shows it.
func TestAGoodStateDirStartsBesideAnUnreadableMirror(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	mirror := filepath.Join(rig.s.State.MirrorDir, "bundle.json")
	if err := os.Remove(mirror); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(rig.dir, "policy.yaml"), mirror); err != nil {
		t.Fatal(err)
	}
	again := rig.syncer(rig.s.Key)
	rig.out.Reset()
	if err := again.Restore(context.Background()); err != nil || again.Current() == nil || again.Current().Doc.Sequence != 1 {
		t.Fatalf("%v %v", again.Current(), err)
	}
	if testutil.ToFloat64(again.Metrics.MirrorBehind) != 1 {
		t.Fatal("port49_inventory_mirror_behind is not 1")
	}
	if n := strings.Count(rig.out.String(), "mirror_dir "+rig.s.State.MirrorDir+" holds a copy the service cannot open"); n != 1 {
		t.Fatalf("said %d times: %s", n, rig.out)
	}
	if strings.Contains(rig.out.String(), "scopes:") {
		t.Fatalf("the line quotes the file: %s", rig.out)
	}
}

// blockSource answers only when its ctx is done.
type blockSource struct{ name string }

func (b blockSource) Name() string { return b.name }
func (b blockSource) Fetch(ctx context.Context) (admission.Inventory, error) {
	<-ctx.Done()
	return admission.Inventory{}, fmt.Errorf("fetch: %w", ctx.Err())
}

// cutSource is a blockSource that ends its sync once it is read.
type cutSource struct {
	blockSource
	cut func()
}

func (c cutSource) Fetch(ctx context.Context) (admission.Inventory, error) {
	c.cut()
	return c.blockSource.Fetch(ctx)
}

// A sync its caller cancels, at shutdown, returns quietly: nothing failed
// that a line or a gauge should say, and the bundle published stands.
func TestASyncItsCallerCancelsIsQuiet(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	rig.s.Sources = []Source{blockSource{name: "a"}}
	rig.out.Reset()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	if res := rig.s.Sync(ctx, "schedule"); res.Outcome != OutcomeFailed || res.Sequence != 1 {
		t.Fatalf("%+v", res)
	}
	if rig.out.Len() != 0 {
		t.Fatalf("said: %s", rig.out)
	}
	if testutil.ToFloat64(rig.s.Metrics.SyncFailing) != 0 ||
		testutil.ToFloat64(rig.s.Metrics.Syncs.WithLabelValues("schedule", OutcomeFailed)) != 0 ||
		testutil.ToFloat64(rig.s.Metrics.SourceErrors.WithLabelValues("a")) != 0 {
		t.Fatal("a canceled sync was counted")
	}
	if cur := rig.s.Current(); cur == nil || cur.Doc.Sequence != 1 {
		t.Fatalf("the bundle published moved: %v", cur)
	}
}

// A source that runs past sync_timeout while its caller is live has failed,
// and says so.
func TestASyncPastItsOwnDeadlineIsAFailure(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	rig.s.Sources = []Source{blockSource{name: "a"}}
	rig.s.Timeout = 20 * time.Millisecond
	if res := rig.s.Sync(context.Background(), "schedule"); res.Outcome != OutcomeFailed || res.Sequence != 1 {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(rig.out.String(), "sync (schedule) failed; still publishing bundle 1: source a: did not "+
		"finish within sync_timeout (20ms): fetch: context deadline exceeded") {
		t.Fatalf("not said: %s", rig.out)
	}
	if testutil.ToFloat64(rig.s.Metrics.SyncFailing) != 1 {
		t.Fatal("port49_inventory_sync_failing is not 1")
	}
	if testutil.ToFloat64(rig.s.Metrics.SourceErrors.WithLabelValues("a")) != 1 {
		t.Fatal("port49_inventory_source_errors_total{source=a} is not 1")
	}
	if cur := rig.s.Current(); cur == nil || cur.Doc.Sequence != 1 {
		t.Fatalf("the bundle published moved: %v", cur)
	}
}

// Final review Minor 1: the service's policy_file is read behind the write
// fence, as port49d reads its own: whoever could write it could weaken the
// service's bound.
func TestAPolicyFileOthersCanWriteFailsTheSync(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	if err := os.Chmod(rig.s.PolicyFile, 0o666); err != nil {
		t.Fatal(err)
	}
	if res := rig.sync(t); res.Outcome != OutcomeFailed || !strings.Contains(res.Reason, "writable by others") {
		t.Fatalf("%+v", res)
	}
}

// Final review Minor 2: a Save that wrote published.json and then failed —
// a full disk — leaves bundle N+1 there but not in force; the next sync
// publishes above it rather than failing on "not above" until a restart.
func TestASaveThatFailsBetweenItsWritesDoesNotWedgeTheService(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	rig.src.inv = devices(4)
	hist := filepath.Join(rig.s.State.Dir, "history")
	if err := os.Chmod(hist, 0o500); err != nil {
		t.Fatal(err)
	}
	res := rig.sync(t)
	os.Chmod(hist, 0o700)
	if res.Outcome != OutcomeFailed || rig.s.Current().Doc.Sequence != 1 {
		t.Fatalf("the fixture's Save did not fail between its writes: %+v", res)
	}
	if res := rig.sync(t); res.Outcome != OutcomePublished || res.Sequence != 3 {
		t.Fatalf("wedged: %+v", res)
	}
}

// Final review Minor 3: a service whose clock stepped back publishes after
// the bundle in force all the same, and says so: port49d refuses a document
// not later than the one it holds.
func TestAClockThatSteppedBackStillPublishesLater(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	start := time.Now().Truncate(time.Second)
	rig.s.Now = func() time.Time { return start }
	rig.sync(t)
	rig.s.Now = func() time.Time { return start.Add(-time.Hour) }
	rig.src.inv = devices(4)
	if res := rig.sync(t); res.Outcome != OutcomePublished || res.Sequence != 2 {
		t.Fatalf("%+v", res)
	}
	if at := rig.s.Current().Doc.PublishedAt; !at.After(start) {
		t.Fatalf("bundle 2 is published %s, not after bundle 1's %s", at, start)
	}
	if !strings.Contains(rig.out.String(), "this host's clock ") ||
		!strings.Contains(rig.out.String(), "is not after bundle 1's published_at") {
		t.Fatalf("not said: %s", rig.out)
	}
}

// stuckSource ignores its context until released, as a connector with a
// bug would.
type stuckSource struct {
	name    string
	release chan struct{}
	inv     admission.Inventory
}

func (s *stuckSource) Name() string { return s.name }
func (s *stuckSource) Fetch(context.Context) (admission.Inventory, error) {
	<-s.release
	return s.inv, nil
}

// Spec §10: every Fetch returns within sync_timeout. One that does not is
// abandoned fetchGrace later, the source is marked hung, and it is not asked
// again until the abandoned call returns.
func TestAFetchPastSyncTimeoutIsAbandoned(t *testing.T) {
	defer func(g time.Duration) { fetchGrace = g }(fetchGrace)
	fetchGrace = 20 * time.Millisecond
	rig := newSyncRig(t, syncPolicy, devices(3))
	stuck := &stuckSource{name: "a", release: make(chan struct{}), inv: devices(3)}
	rig.s.Sources, rig.s.Timeout = []Source{stuck}, 50*time.Millisecond
	start := time.Now()
	res := rig.sync(t)
	if res.Outcome != OutcomeFailed || !strings.Contains(res.Reason, "source a: did not return within sync_timeout") ||
		time.Since(start) > 2*time.Second {
		t.Fatalf("%+v after %s", res, time.Since(start))
	}
	if testutil.ToFloat64(rig.s.Metrics.SourceHung.WithLabelValues("a")) != 1 {
		t.Fatal("source_hung")
	}
	if res := rig.sync(t); res.Outcome != OutcomeFailed ||
		!strings.Contains(res.Reason, "its fetch abandoned at an earlier sync has not returned") {
		t.Fatalf("asked again while out: %+v", res)
	}
	close(stuck.release)
	deadline := time.Now().Add(2 * time.Second)
	for {
		res := rig.sync(t)
		if res.Outcome == OutcomePublished {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never published once released: %+v", res)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if testutil.ToFloat64(rig.s.Metrics.SourceHung.WithLabelValues("a")) != 0 {
		t.Fatal("source_hung stayed 1")
	}
}

// A source that honours its context and runs out of time says so.
func TestAFetchThatRunsOutOfTimeSaysSo(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.s.Sources = []Source{fetchFunc(func(ctx context.Context) (admission.Inventory, error) {
		<-ctx.Done()
		return admission.Inventory{}, ctx.Err()
	})}
	rig.s.Timeout = 30 * time.Millisecond
	if res := rig.sync(t); res.Outcome != OutcomeFailed ||
		!strings.Contains(res.Reason, "did not finish within sync_timeout (30ms): context deadline exceeded") {
		t.Fatalf("%+v", res)
	}
}

type fetchFunc func(context.Context) (admission.Inventory, error)

func (fetchFunc) Name() string                                             { return "a" }
func (f fetchFunc) Fetch(ctx context.Context) (admission.Inventory, error) { return f(ctx) }

// Spec §8, §10: a platform with no adapter is served by the generic one,
// and that is said, never silent — whatever the source.
func TestAGenericPlatformIsSaidAndCounted(t *testing.T) {
	inv := devices(3)
	inv.Devices[0].Platform, inv.Devices[1].Platform = "eos-lab", "eos-lab"
	rig := newSyncRig(t, syncPolicy, inv)
	res := rig.sync(t)
	if res.Outcome != OutcomePublished || len(res.Generic) != 1 || res.Generic[0] != (GenericPlatform{"eos-lab", 2}) {
		t.Fatalf("%+v %s", res, rig.out)
	}
	const line = `platform "eos-lab" (2 devices) is unknown, so port49 sends no privilege level and answers only the shell service. ` +
		"Some logins fail. If it is another name for a platform port49 has (`port49 platform list` shows them), translate it " +
		"under platform_aliases in port49-inventory.yaml and restart port49-inventory, or correct it in a source of type file. If not, define a platform of its own under " +
		"platforms: in the policy, named with lowercase letters, digits and _, and translate it to that name"
	if !strings.Contains(rig.out.String(), "port49-inventory: bundle 1: "+line+"\n") {
		t.Fatalf("%s", rig.out)
	}
	if got := (GenericPlatform{"nokia_srlinux", 1}).Line(); !strings.HasPrefix(got, `platform "nokia_srlinux" (1 device) is unknown, `) ||
		!strings.HasSuffix(got, "If not, define it under platforms: in the policy") {
		t.Errorf("%s", got)
	}
	if words := plainwords.Find(line); len(words) > 0 {
		t.Errorf("says %q", words)
	}
	if testutil.ToFloat64(rig.s.Metrics.GenericDevices) != 2 {
		t.Fatal("generic_platform_devices")
	}
	rig.out.Reset()
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged || len(res.Generic) != 1 || rig.out.Len() != 0 {
		t.Fatalf("an unchanged sync said it again: %+v %q", res, rig.out)
	}
	rig.src.inv = devices(3)
	rig.sync(t)
	if testutil.ToFloat64(rig.s.Metrics.GenericDevices) != 0 {
		t.Fatal("the gauge did not fall")
	}
}

// Review I1: the hung gauge falls when the abandoned call returns, not at
// that source's next fetch, which may be an interval away.
func TestTheHungGaugeFallsWhenTheCallReturns(t *testing.T) {
	defer func(g time.Duration) { fetchGrace = g }(fetchGrace)
	fetchGrace = 20 * time.Millisecond
	rig := newSyncRig(t, syncPolicy, devices(3))
	stuck := &stuckSource{name: "a", release: make(chan struct{}), inv: devices(3)}
	rig.s.Sources, rig.s.Timeout = []Source{stuck}, 50*time.Millisecond
	if res := rig.sync(t); res.Outcome != OutcomeFailed {
		t.Fatalf("%+v", res)
	}
	close(stuck.release)
	deadline := time.Now().Add(2 * time.Second)
	for testutil.ToFloat64(rig.s.Metrics.SourceHung.WithLabelValues("a")) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("source_hung stayed 1 once the call returned")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Review M2, M3: a shutdown with a source that ignores its context returns
// at once and quietly; the source is not marked hung, since no sync_timeout
// passed, and the next sync waits for the call cut short, within its own
// bound, before asking again.
func TestAShutdownWithAStuckSourceReturnsQuietly(t *testing.T) {
	defer func(g time.Duration) { fetchGrace = g }(fetchGrace)
	fetchGrace = time.Minute // a wait for the grace would show
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	rig.out.Reset()
	stuck := &stuckSource{name: "a", release: make(chan struct{}), inv: devices(4)}
	rig.s.Sources = []Source{stuck}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)
	start := time.Now()
	res := rig.s.Sync(ctx, "schedule")
	if res.Outcome != OutcomeFailed || time.Since(start) > fetchGrace/2 || rig.out.Len() != 0 {
		t.Fatalf("%+v after %s: %q", res, time.Since(start), rig.out)
	}
	if testutil.ToFloat64(rig.s.Metrics.SourceHung.WithLabelValues("a")) != 0 ||
		testutil.ToFloat64(rig.s.Metrics.SourceErrors.WithLabelValues("a")) != 0 ||
		testutil.ToFloat64(rig.s.Metrics.Syncs.WithLabelValues("schedule", OutcomeFailed)) != 0 {
		t.Fatal("a shutdown was counted")
	}
	// The call cut short returns during the next sync, which then asks again.
	time.AfterFunc(20*time.Millisecond, func() { close(stuck.release) })
	if res := rig.sync(t); res.Outcome != OutcomePublished || res.Sequence != 2 {
		t.Fatalf("%+v %s", res, rig.out)
	}
}

// Review M4: spec §10 abandons only a source that has not returned 5 s past
// the deadline, so a whole answer inside the grace is used, and the source
// is not marked hung.
func TestALateAnswerInsideTheGraceIsUsed(t *testing.T) {
	defer func(g time.Duration) { fetchGrace = g }(fetchGrace)
	fetchGrace = time.Minute // the answer is inside it, however slow this machine is
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	rig.s.Sources = []Source{fetchFunc(func(ctx context.Context) (admission.Inventory, error) {
		<-ctx.Done()
		time.Sleep(10 * time.Millisecond)
		return devices(4), nil
	})}
	rig.s.Timeout = 30 * time.Millisecond
	if res := rig.sync(t); res.Outcome != OutcomePublished || res.Sequence != 2 {
		t.Fatalf("%+v", res)
	}
	if testutil.ToFloat64(rig.s.Metrics.SourceHung.WithLabelValues("a")) != 0 {
		t.Fatal("a source that returned inside the grace was marked hung")
	}
}

// Review M1: the generic gauge is the bundle in force's, so a sync that
// fails to keep its bundle leaves it as it was.
func TestTheGenericGaugeIsTheBundleInForces(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a read-only directory")
	}
	rig := newSyncRig(t, syncPolicy, devices(3))
	rig.sync(t)
	if err := os.Chmod(rig.s.State.Dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(rig.s.State.Dir, 0o700) })
	inv := devices(4)
	inv.Devices[3].Platform = "eos-lab"
	rig.src.inv = inv
	if res := rig.sync(t); res.Outcome != OutcomeFailed {
		t.Fatalf("%+v", res)
	}
	if testutil.ToFloat64(rig.s.Metrics.GenericDevices) != 0 {
		t.Fatal("the gauge counts a bundle not published")
	}
}

// A call a shutdown cut short that is still out at the end of the next
// sync's bound is abandoned then, and marked hung until it returns.
func TestACallCutShortAndStillOutIsAbandonedAtTheNextBound(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	stuck := &stuckSource{name: "a", release: make(chan struct{}), inv: devices(3)}
	rig.s.Sources, rig.s.Timeout = []Source{stuck}, 30*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rig.s.Sync(ctx, "schedule")
	if res := rig.sync(t); res.Outcome != OutcomeFailed || !strings.Contains(res.Reason,
		"source a: its fetch cut short at an earlier sync did not return within sync_timeout (30ms); it is abandoned") {
		t.Fatalf("%+v", res)
	}
	if testutil.ToFloat64(rig.s.Metrics.SourceHung.WithLabelValues("a")) != 1 {
		t.Fatal("source_hung")
	}
	close(stuck.release)
	deadline := time.Now().Add(2 * time.Second)
	for testutil.ToFloat64(rig.s.Metrics.SourceHung.WithLabelValues("a")) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("source_hung stayed 1 once the call returned")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v", res)
	}
}

// attrPolicy admits by attribute: an address-less device stays admitted.
const attrPolicy = `
platform_set: 1.4.0
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
key_groups: [{match: {attributes: {site: dc1}}, key_ref: lab_key}]
`

func sited(inv admission.Inventory, addressed bool) admission.Inventory {
	for i := range inv.Devices {
		inv.Devices[i].Attributes = map[string]string{"site": "dc1"}
		if !addressed {
			inv.Devices[i].Addresses = nil
		}
	}
	return inv
}

// Pre-flight I2: a source that strips every device's address, the names
// and the key group's attribute kept, has them held by its bound.
func TestASourceThatStripsEveryAddressIsHeld(t *testing.T) {
	rig := newSyncRig(t, attrPolicy, sited(devices(20), true))
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v", res)
	}
	rig.src.inv = sited(devices(20), false)
	res := rig.sync(t)
	if len(res.HeldRemovals) != 20 || res.HeldRemovals[0].FirstRemoval() != "no_address" ||
		len(rig.s.Current().Inv.Devices[0].Addresses) == 0 {
		t.Fatalf("%+v", res)
	}
	// One device of twenty is under the 10% bound, on a service that holds nothing yet.
	rig = newSyncRig(t, attrPolicy, sited(devices(20), true))
	rig.sync(t)
	one := sited(devices(20), true)
	one.Devices[0].Addresses = nil
	rig.src.inv = one
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("one device: %+v", res)
	}
}

// Pre-flight I2: the service's bound and port49d's count the same devices
// out of service, so a bundle the service publishes is never refused by
// port49d's bound for a reason the service could not see, nor the other way
// round. Each side parses as it does in production: the service with the
// policy as written, port49d's copy with its keys: block.
func TestTheServicesBoundAndPort49dsAgree(t *testing.T) {
	const n, bound = 20, 10
	prevInv := sited(devices(n), true)
	// The last device never had an address, and the one before it is
	// already refused: neither is newly out of service when it has none.
	prevInv.Devices[n-1].Addresses = nil
	prevInv.Devices[n-2].Attributes = map[string]string{"site": "dc2"}
	names := make([]string, n)
	for i, d := range prevInv.Devices {
		names[i] = d.Name
	}
	prev := &Published{Doc: bundle.Document{Sources: map[string][]string{"a": names}}, Inv: prevInv}
	// The service reads the policy as written; port49d's copy carries the
	// keys: block that defines the key the group names.
	parse := func(inv admission.Inventory, keyed bool) *policy.Policy {
		env, body := policy.Env{}, attrPolicy
		if keyed {
			body += "keys: {lab_key: {current: {version: 1, secret_ref: \"env:PORT49_KEY_TEST\"}}}\n"
		}
		p, err := bundle.Parse([]byte(body), inv, env)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for removed := 0; removed <= 3; removed++ {
		for refused := 0; refused <= 3; refused++ {
			for bare := 0; bare <= 3; bare++ {
				// Devices 0.. are removed, then refused (the key group's
				// attribute gone), then left with no address.
				next := sited(devices(n), true)
				next.Devices[n-1].Addresses = nil
				next.Devices[n-2].Attributes = map[string]string{"site": "dc2"}
				next.Devices[n-2].Addresses = nil
				for i := removed; i < removed+refused; i++ {
					next.Devices[i].Attributes = map[string]string{"site": "dc2"}
				}
				for i := removed + refused; i < removed+refused+bare; i++ {
					next.Devices[i].Addresses = nil
				}
				// A refused device left bare too counts once, as refused.
				if refused > 0 {
					next.Devices[removed].Addresses = nil
				}
				next.Devices = next.Devices[removed:]
				now := map[string]bool{}
				for _, d := range next.Devices {
					now[d.Name] = true
				}
				service := checkSafety(prev, parse(prevInv, false), parse(next, false), now,
					bound, "policy.yaml", time.Now(), nil)
				port49d := bundle.CheckFrom(parse(prevInv, true), parse(next, true), bound, "fix the source of truth", nil, time.Now())
				if (service == nil) != (port49d == nil) {
					t.Fatalf("removed %d refused %d bare %d: the service says %v, port49d says %v", removed, refused,
						bare, service, port49d)
				}
				if want := (removed+refused+bare)*100 > n*bound; want != (service != nil) {
					t.Fatalf("removed %d refused %d bare %d: refused is %v, want %v (%v)", removed, refused, bare,
						service != nil, want, service)
				}
			}
		}
	}
}

// confirmSource is a memSource that records the names it is given to
// confirm a removal against before each Fetch.
type confirmSource struct {
	memSource
	against [][]string // one per Fetch: nil when none was given
	given   []string
	isGiven bool
}

func (c *confirmSource) ConfirmAgainst(names []string) {
	c.given, c.isGiven = slices.Clone(names), true
}
func (c *confirmSource) Fetch(ctx context.Context) (admission.Inventory, error) {
	if c.isGiven {
		c.against = append(c.against, c.given)
	} else {
		c.against = append(c.against, nil)
	}
	c.given, c.isGiven = nil, false
	return c.memSource.Fetch(ctx)
}

// Final review M2: a source confirms a removal against the names the bundle
// in force holds for it, not against its own last read, which a refused sync
// discards; so a refusal, and a restart that restores the bundle, leave the
// baseline where the devices are.
func TestARemovalIsConfirmedAgainstTheBundleInForce(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	src := &confirmSource{memSource: memSource{name: "a", inv: devices(3)}}
	rig.s.Sources = []Source{src}
	want := []string{"leaf-01", "leaf-02", "leaf-03"}
	if res := rig.sync(t); res.Outcome != "published" {
		t.Fatalf("%+v", res)
	}
	src.inv = devices(1)
	if res := rig.sync(t); len(res.HeldRemovals) != 2 {
		t.Fatalf("%+v", res)
	}
	if res := rig.sync(t); len(res.HeldRemovals) != 2 {
		t.Fatalf("%+v", res)
	}
	// No bundle before the first: nothing to confirm against. Then the
	// bundle's names, refusal or not.
	if src.against[0] != nil || !slices.Equal(src.against[1], want) || !slices.Equal(src.against[2], want) {
		t.Fatalf("confirmed against %q", src.against)
	}
	restarted := rig.syncer(nil)
	restarted.Key = rig.s.Key
	restarted.VerifyKeys = rig.pubs()
	fresh := &confirmSource{memSource: memSource{name: "a", inv: devices(1)}}
	restarted.Sources = []Source{fresh}
	if err := restarted.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if res := restarted.Sync(context.Background(), "startup"); len(res.HeldRemovals) != 2 ||
		len(fresh.against) != 1 || !slices.Equal(fresh.against[0], want) {
		t.Fatalf("after a restart: %+v, confirmed against %q", res, fresh.against)
	}
	// A source the bundle in force does not name confirms against nothing.
	rig.src.inv = devices(3)
	other := &confirmSource{memSource: memSource{name: "b", inv: admission.Inventory{}}}
	rig.s.Sources = []Source{src, other}
	src.inv = devices(3)
	rig.sync(t)
	if got := other.against[0]; got == nil || len(got) != 0 {
		t.Fatalf("a new source confirmed against %q", got)
	}
}

// publishedSource records the devices it is given before each Fetch.
type publishedSource struct {
	memSource
	given [][]admission.Device
}

func (p *publishedSource) LastPublished(devices []admission.Device) {
	p.given = append(p.given, devices)
}

// A source gets the devices the bundle in force holds from it, with their values, and none of another source's.
func TestASourceIsGivenItsPublishedDevices(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	all := devices(3).Devices
	a := &publishedSource{memSource: memSource{name: "a", inv: admission.Inventory{Devices: all[:2]}}}
	b := &publishedSource{memSource: memSource{name: "b", inv: admission.Inventory{Devices: all[2:]}}}
	rig.s.Sources = []Source{a, b}
	for range 2 {
		if res := rig.sync(t); res.Outcome == "refused" || res.Outcome == "failed" {
			t.Fatalf("%+v", res)
		}
	}
	if len(a.given) != 2 || len(a.given[0]) != 0 || len(a.given[1]) != 2 || a.given[1][0].Platform != all[0].Platform ||
		len(b.given[1]) != 1 || b.given[1][0].Name != all[2].Name {
		t.Fatalf("a got %+v\nb got %+v", a.given, b.given)
	}
}

// baselineSource keeps its own baseline as sot.Source does: ConfirmAgainst
// sets it, and a Fetch that returns replaces it with the names it read. Its
// first Fetch after hold is set waits for release. seen is the baseline each
// Fetch began with.
type baselineSource struct {
	mu      sync.Mutex
	inv     admission.Inventory
	last    []string
	seen    [][]string
	hold    bool
	release chan struct{}
}

func (b *baselineSource) Name() string { return "a" }
func (b *baselineSource) ConfirmAgainst(names []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.last = slices.Clone(names)
}
func (b *baselineSource) Fetch(context.Context) (admission.Inventory, error) {
	b.mu.Lock()
	b.seen = append(b.seen, slices.Clone(b.last))
	hold, inv := b.hold, b.inv
	b.hold = false
	b.mu.Unlock()
	if hold {
		<-b.release
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.last = nil
	for _, d := range inv.Devices {
		b.last = append(b.last, d.Name)
	}
	return inv, nil
}

// Final re-review N1: the bundle's names are handed over after the syncer
// has waited for a fetch an earlier sync cut short, so that call's return,
// which replaces the source's baseline with what it read, cannot overwrite
// them.
func TestTheBaselineIsGivenAfterACutShortFetchReturns(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	src := &baselineSource{inv: devices(3), release: make(chan struct{})}
	rig.s.Sources, rig.s.Timeout = []Source{src}, 5*time.Second
	if res := rig.sync(t); res.Outcome != OutcomePublished {
		t.Fatalf("%+v", res)
	}
	// Cut short by its caller: the call stays out, and will read one device.
	src.mu.Lock()
	src.hold, src.inv = true, devices(1)
	src.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rig.s.Sync(ctx, "schedule")
	done := make(chan Result)
	go func() { done <- rig.s.Sync(context.Background(), "schedule") }()
	// The next sync is waiting for the call cut short; let it return.
	time.Sleep(50 * time.Millisecond)
	close(src.release)
	<-done
	src.mu.Lock()
	defer src.mu.Unlock()
	want := []string{"leaf-01", "leaf-02", "leaf-03"}
	if got := src.seen[len(src.seen)-1]; !slices.Equal(got, want) {
		t.Fatalf("the fetch after the cut-short call began from %q, want the bundle's %q", got, want)
	}
}

const siteSyncPolicy = `
platform_set: 1.4.0
scopes: [{name: dc1, match: {site: dc1}, on_missing: exclude}]
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: dc1, roles: [r]}]
key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: lab_key}]
`

// inSite is n devices in site dc1, the first moved of them in site to.
func inSite(n, moved int, to string) admission.Inventory {
	inv := devices(n)
	for i := range inv.Devices {
		s := "dc1"
		if i < moved {
			s = to
		}
		inv.Devices[i].Attributes = map[string]string{"site": s}
	}
	return inv
}

func TestASyncThatTakesOneDevicesLastGrantPublishesAndSaysSo(t *testing.T) {
	rig := newSyncRig(t, siteSyncPolicy, inSite(20, 0, ""))
	rig.sync(t)
	rig.src.inv = inSite(20, 1, "lab")
	res := rig.sync(t)
	if res.Outcome != "published" || !slices.Equal(res.NoAccess, []string{"leaf-01"}) {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(rig.out.String(), "bundle 2: ! nobody can log in to leaf-01 any more") {
		t.Fatalf("the log: %s", rig.out.String())
	}
}

func TestASyncThatTakesManyDevicesLastGrantIsHeld(t *testing.T) {
	rig := newSyncRig(t, siteSyncPolicy, inSite(10, 0, ""))
	rig.sync(t)
	rig.src.inv = inSite(10, 3, "lab")
	res := rig.sync(t)
	if len(res.HeldRemovals) != 3 || res.HeldRemovals[0].FirstRemoval() != "no_login" ||
		res.HeldRemovals[0].Device != "leaf-01" || res.Sequence != 2 {
		t.Fatalf("%+v", res)
	}
}

// A dry run says what a sync would say, so an operator sees it before the change is published.
func TestADryRunNamesTheDevicesNobodyCouldLogInTo(t *testing.T) {
	rig := newSyncRig(t, siteSyncPolicy, inSite(20, 0, ""))
	rig.sync(t)
	rig.src.inv = inSite(20, 1, "lab")
	res := rig.s.Preview(t.Context())
	if !res.DryRun || !slices.Equal(res.NoAccess, []string{"leaf-01"}) || rig.s.Current().Doc.Sequence != 1 {
		t.Fatalf("%+v", res)
	}
}

// The sync runs unattended and compares with the bundle it last published, so a source that loses one device per
// sync would empty a fleet step by step if one removal were free, as it is in a reload of a file an operator edited.
// The sync judges by the plain percentage: one of five at 10% waits, and 100 or a source's own limit lets it by.
func TestASyncDoesNotLetOneDeviceGoFree(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(5))
	rig.sync(t)
	rig.src.inv = devices(4)
	if res := rig.sync(t); res.Sequence != 2 || len(res.HeldRemovals) != 1 || res.HeldRemovals[0].Device != "leaf-05" {
		t.Fatalf("one of five at 10%%: %+v", res)
	}
	if !strings.Contains(rig.out.String(), "1 device waits for approval (list ") {
		t.Fatalf("the line: %s", rig.out)
	}
	rig.s.MaxRemovedPercent = 20 // it waited before, so it waits until it is approved or undone
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged || len(res.HeldRemovals) != 1 {
		t.Fatalf("one of five at 20%%, held before: %+v", res)
	}
	rig2 := newSyncRig(t, syncPolicy, devices(5))
	rig2.sync(t)
	rig2.s.MaxRemovedPercent = 20
	rig2.src.inv = devices(4)
	if res := rig2.sync(t); res.Outcome != "published" || len(res.HeldRemovals) != 0 {
		t.Fatalf("one of five at 20%%: %+v", res)
	}
}
