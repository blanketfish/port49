package broker

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
)

const keyStatusPath = "/v1/keys/status"

// spyKeyUses counts what the handler reads, and fails when told.
type spyKeyUses struct {
	*memory.Store
	reads atomic.Int32
	err   error
}

func (s *spyKeyUses) KeyUses(ctx context.Context) ([]store.KeyUse, []store.KeyReporter, error) {
	s.reads.Add(1)
	if s.err != nil {
		return nil, nil, s.err
	}
	return s.Store.KeyUses(ctx)
}

// keyedPolicy is the fixture's policy with a keys: block and a key group over
// its two devices.
func keyedPolicy(t *testing.T, f *mfaFixture, o mfaOpts) {
	t.Helper()
	body := mfaPolicy(o) + `
key_groups:
  - {match: {cidr: 172.100.100.0/24}, key_ref: prod_key}
keys:
  prod_key:
    current: {version: 3, secret_ref: env:PORT49_KEY_STATUS_TEST_V3}
    accept:
      - {version: 2, secret_ref: env:PORT49_KEY_STATUS_TEST_V2, retire_after: 2099-01-31}
`
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Load(path, policy.Env{Devices: f.inventory()})
	if err != nil {
		t.Fatal(err)
	}
	f.b.Policy.Swap(pol)
}

func keyStatusFixture(t *testing.T, opts ...mfaOpt) (*mfaFixture, *spyKeyUses) {
	t.Helper()
	f := newMFAFixture(t, opts...)
	spy := &spyKeyUses{Store: memory.New(f.b.Now)}
	f.b.KeyUse = spy
	return f, spy
}

// The right opens it with no touch, and the answer is the tally.
func TestKeyStatusAnswersUnderItsRightWithNoTouch(t *testing.T) {
	f, spy := keyStatusFixture(t, withBobAPI("read_key_status"))
	keyedPolicy(t, f, f.opts)
	code, raw := f.bob.conn.do(t, "GET", keyStatusPath, nil, "")
	var out api.KeyStatus
	if code != 200 || json.Unmarshal(raw, &out) != nil {
		t.Fatalf("answered %d %s", code, raw)
	}
	if len(out.Keys) != 1 || out.Keys[0].KeyRef != "prod_key" || out.Keys[0].Devices < 2 || out.Keys[0].NotSeen != out.Keys[0].Devices {
		t.Fatalf("%+v", out.Keys)
	}
	if spy.reads.Load() != 1 {
		t.Fatalf("read the store %d times", spy.reads.Load())
	}
	if f.adminRecords(t, "admin_touch_required") != 0 {
		t.Fatal("the read asked for a touch")
	}
	if n := recordsWith(t, f, "read_key_status", ""); n != 0 {
		t.Fatalf("an answered read wrote %d records", n)
	}
}

// Without the right: 403, one record, no read of the store.
func TestKeyStatusWithoutTheRightIsRefusedRecordedAndNeverReadsTheStore(t *testing.T) {
	for name, opts := range map[string][]mfaOpt{
		"no right":                 {},
		"explain_others alone":     {withBobAPI("explain_others")},
		"another admin right":      {withBobAPI("revoke_others")},
		"the inventory sync right": {withBobAPI("sync_inventory")},
	} {
		t.Run(name, func(t *testing.T) {
			f, spy := keyStatusFixture(t, opts...)
			code, raw := f.bob.conn.do(t, "GET", keyStatusPath, nil, "")
			if ans := decodeAdminAnswer(t, raw); code != 403 || ans.Error != "api_right_missing" {
				t.Fatalf("answered %d %s, want 403 api_right_missing", code, ans.Error)
			}
			if !strings.Contains(string(raw), "read_key_status") {
				t.Fatalf("the refusal does not name the right: %s", raw)
			}
			if n := recordsWith(t, f, "read_key_status", "api_right_missing"); n != 1 {
				t.Fatalf("%d records, want 1", n)
			}
			if spy.reads.Load() != 0 {
				t.Fatal("a refused caller made the broker read the store")
			}
		})
	}
}

// A store that fails: 503 store_unavailable with its own words only; the
// cause is in the broker's log and nowhere in the answer.
func TestKeyStatusStoreErrorIs503AndNeverTheCause(t *testing.T) {
	f, spy := keyStatusFixture(t, withBobAPI("read_key_status"))
	spy.err = errors.New("etcd at 10.9.8.7:2379 refused the read of /port49/v1/ku/")
	code, raw := f.bob.conn.do(t, "GET", keyStatusPath, nil, "")
	if ans := decodeAdminAnswer(t, raw); code != 503 || ans.Error != "store_unavailable" {
		t.Fatalf("answered %d %s, want 503 store_unavailable", code, ans.Error)
	}
	for _, leak := range []string{"10.9.8.7", "etcd", "/port49/"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("the answer holds %q: %s", leak, raw)
		}
	}
}

// An offline command has no store: 503, not an empty tally.
func TestKeyStatusWithNoKeyUseStoreIs503(t *testing.T) {
	f := newMFAFixture(t, withBobAPI("read_key_status"))
	code, raw := f.bob.conn.do(t, "GET", keyStatusPath, nil, "")
	if ans := decodeAdminAnswer(t, raw); code != 503 || ans.Error != "store_unavailable" {
		t.Fatalf("answered %d %s, want 503 store_unavailable", code, ans.Error)
	}
}

// The answer holds device names, key names, versions and times: no address and
// no secret_ref, and none of the policy's.
func TestKeyStatusHoldsNoAddressAndNoSecretRef(t *testing.T) {
	f, spy := keyStatusFixture(t, withBobAPI("read_key_status"))
	keyedPolicy(t, f, f.opts)
	now := f.b.Now()
	if err := spy.PutKeyUses(context.Background(), []store.KeyUse{
		{Device: "core-sw01", KeyRef: "prod_key", Version: 3, Server: "aaa-1", Addr: netip.MustParseAddr("172.100.100.51"), At: now.Add(-time.Minute)},
		{Device: "edge-sw01", KeyRef: "prod_key", Version: 2, Server: "aaa-1", Addr: netip.MustParseAddr("172.100.100.52"), At: now.Add(-time.Minute)},
		{Device: "stranger", KeyRef: "prod_key", Version: 2, Server: "aaa-1", Addr: netip.MustParseAddr("192.0.2.77"), At: now.Add(-time.Minute)},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := spy.PutKeyReporter(context.Background(), store.KeyReporter{Server: "aaa-1", At: now, Started: now}); err != nil {
		t.Fatal(err)
	}
	code, raw := f.bob.conn.do(t, "GET", keyStatusPath, nil, "")
	if code != 200 {
		t.Fatalf("answered %d %s", code, raw)
	}
	for _, leak := range []string{"172.100.100", "192.0.2.77", "secret_ref", "PORT49_KEY_STATUS_TEST", "env:"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("the answer holds %q: %s", leak, raw)
		}
	}
	var out api.KeyStatus
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, d := range out.Devices {
		states[d.Device] = d.State
	}
	if states["core-sw01"] != "current" || states["edge-sw01"] != "old" || states["stranger"] != "not_in_inventory" {
		t.Fatalf("%v", states)
	}
}
