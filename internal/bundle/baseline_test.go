package bundle

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
)

// A kept baseline diffs as the policy it came from does: the swap and the
// start share one path (#86).
func TestDiffFromABaselineIsTheSwapsDiff(t *testing.T) {
	tls := dev("leaf-01", "10.0.1.1", map[string]string{"site": "dc1"})
	tls.Transport = admission.TransportTLS
	tcp := tls
	tcp.Transport = ""
	moved := dev("sw-01", "10.0.1.1", nil)
	moved.Platform = "cisco_nxos"
	denyOld, denyNew := mustDeny(t, "dc1"), mustDeny(t, "lab")
	pairs := map[string][2]*policy.Policy{
		"first test's": {
			mustBundle(t, dev("leaf-01", "10.0.1.1", map[string]string{"site": "dc1"}),
				dev("leaf-02", "10.0.1.2", map[string]string{"site": "dc1"}), dev("gone", "10.0.1.3", nil)),
			mustBundle(t, dev("leaf-01", "10.0.1.1 10.66.0.1", map[string]string{"site": "campus"}),
				dev("leaf-02", "10.0.1.2", map[string]string{"site": "dc1"}), dev("fresh", "192.0.2.7", nil)),
		},
		"transport flip":   {mustBundle(t, tcp), mustBundle(t, tls)},
		"platform change":  {mustBundle(t, dev("sw-01", "10.0.1.1", nil)), mustBundle(t, moved)},
		"deny scope leave": {denyOld, denyNew},
		"move": {
			mustBundle(t, dev("leaf-01", "10.0.1.1", nil), dev("leaf-02", "10.0.1.2", nil)),
			mustBundle(t, dev("leaf-01", "10.0.1.1 10.0.1.2", nil), dev("leaf-02", "10.0.1.9", nil)),
		},
		"swapped pair": {
			mustBundle(t, dev("leaf-01", "10.0.1.1", nil), dev("leaf-02", "10.0.1.2", nil)),
			mustBundle(t, dev("leaf-01", "10.0.1.2", nil), dev("leaf-02", "10.0.1.1", nil)),
		},
	}
	// The security-record kinds a lost field would hide: a pin moving a key, a
	// device becoming admitted or refused (I5), a quarantine on and off, and a
	// bundle that does not assess admission.
	pinned := dev("leaf-02", "10.0.1.2", map[string]string{"site": "dc1"})
	pinned.KeyRef = "lab_key"
	stray := dev("stray", "192.0.2.8", nil)
	strayIn := dev("stray", "10.0.1.8", nil)
	pairs["I5 key_ref and admission"] = [2]*policy.Policy{
		mustBundle(t, dev("leaf-02", "10.0.1.2", map[string]string{"site": "dc1"}), stray), mustBundle(t, pinned, strayIn)}
	devs := []admission.Device{dev("a", "10.0.3.1", nil), dev("b", "10.0.3.2", nil),
		dev("c", "10.0.3.3", map[string]string{"site": "campus"}), dev("d", "10.0.3.4", map[string]string{"site": "dc1"})}
	pairs["quarantine on and off"] = [2]*policy.Policy{mustBundle(t, devs...), quarantineOn(t, devs, "campus", "dc")}
	unassessed := func(devices ...admission.Device) *policy.Policy {
		raw := strings.Replace(withScopes, "key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: prod_key}]\n", "", 1)
		p, err := Parse([]byte(raw), admission.Inventory{Devices: devices}, policy.Env{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	pairs["unassessed"] = [2]*policy.Policy{unassessed(dev("a", "10.0.3.1", nil)),
		unassessed(dev("a", "10.0.3.1", nil), dev("b", "10.0.3.2", nil))}
	now := time.Now()
	for name, p := range pairs {
		for dir, pair := range map[string][2]*policy.Policy{"forward": p, "reverse": {p[1], p[0]}} {
			raw, err := json.Marshal(BaselineOf(pair[0], now))
			if err != nil {
				t.Fatal(err)
			}
			var decoded Baseline
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatal(err)
			}
			want := oracleDiff(pair[0], pair[1], now)
			if len(want.Changes) == 0 {
				t.Fatalf("%s %s: the fixture changes nothing", name, dir)
			}
			if got := DiffFrom(decoded, pair[1], now); !reflect.DeepEqual(got, want) {
				t.Errorf("%s %s: DiffFrom = %+v, oracle = %+v", name, dir, got, want)
			}
			if got := Diff(pair[0], pair[1], now); !reflect.DeepEqual(got, want) {
				t.Errorf("%s %s: Diff = %+v, oracle = %+v", name, dir, got, want)
			}
		}
	}
}

func mustDeny(t *testing.T, site string) *policy.Policy {
	t.Helper()
	p, err := Parse([]byte(withDenyScope), admission.Inventory{Devices: []admission.Device{
		dev("srx-01", "10.0.1.1", map[string]string{"site": site})}}, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestABaselineIsSnakeCaseAndVersioned(t *testing.T) {
	raw, err := json.Marshal(BaselineOf(mustBundle(t, dev("leaf-01", "10.0.1.1", map[string]string{"site": "campus"}),
		dev("leaf-02", "10.0.1.2", nil)), time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{`"version":1`, `"admission_assessed":`, `"key_ref":`, `"security_log":`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in %s", want, s)
		}
	}
	for _, key := range regexp.MustCompile(`"([A-Za-z_0-9]+)":`).FindAllStringSubmatch(s, -1) {
		if key[1] != strings.ToLower(key[1]) {
			t.Errorf("key %q is not snake_case", key[1])
		}
	}
}

// A quarantine that ended while the process was down is not an
// admission_changed: the kept span is judged at the start's present.
func TestAQuarantineThatEndedIsNotAnAdmissionChange(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	old := Baseline{Version: BaselineVersion, Bundle: "old", Assessed: true, Devices: []BaselineDevice{{
		Name: "leaf-01", Platform: "arista_eos", Transport: "tcp", KeyRef: "prod_key",
		Quarantine: []QuarantineSpan{{From: t0, Until: t0.Add(time.Hour)}},
	}}}
	new := mustBundle(t, dev("leaf-01", "10.0.1.1", nil))
	admissionChange := func(now time.Time) (Change, bool) {
		for _, c := range DiffFrom(old, new, now).Changes {
			if c.Kind == AdmissionChanged {
				return c, true
			}
		}
		return Change{}, false
	}
	if c, ok := admissionChange(t0.Add(2 * time.Hour)); ok {
		t.Fatalf("a quarantine that ended is not a change: %+v", c)
	}
	c, ok := admissionChange(t0.Add(time.Minute))
	if !ok || c.From != "quarantined" || c.To != "admitted" || !c.Security {
		t.Fatalf("a quarantine still in force then lifted: %+v, %v", c, ok)
	}
}
