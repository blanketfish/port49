package invcompare

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/policy"
)

const pol = `
platform_set: 1.0.0
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: admin, permit: ["**"]}]
subjects: [{name: s, identity: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
key_groups: [{match: {cidr: 10.0.0.0/8}, key_ref: lab_key}]
`

func load(t *testing.T, devices ...string) *policy.Policy {
	t.Helper()
	var inv admission.Inventory
	for i, d := range devices {
		inv.Devices = append(inv.Devices, admission.Device{Name: d, Platform: "arista_eos",
			Addresses: []netip.Addr{netip.MustParseAddr(fmt.Sprintf("10.0.0.%d", i+1))}})
	}
	p, err := bundle.Parse([]byte(pol), inv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckRefusesWhatReloadRefuses(t *testing.T) {
	old := load(t, "a", "b", "c", "d", "e", "f", "g", "h", "i", "j")
	gone := load(t, "a", "b", "c", "d", "e", "f", "g", "h")
	err := Check(old, gone, config.InventoryLimits{MaxRemovedPercent: 10, MaxConnectionChanges: 3}, time.Now())
	if err == nil {
		t.Fatal("two of ten devices removed is over 10 percent")
	}
	if err := Check(old, gone, config.InventoryLimits{MaxRemovedPercent: 100, MaxConnectionChanges: 3}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestFetchErrorsKeepTheirKind(t *testing.T) {
	// A client with nothing behind it fails to fetch, and says so by type.
	_, _, err := Fetch(context.Background(), refuses{}, nil, 0)
	var fe *FetchError
	if !errors.As(err, &fe) || !strings.Contains(err.Error(), "down") {
		t.Fatalf("%v", err)
	}
	_, _, err = Fetch(context.Background(), bytesOf("not a bundle"), nil, 0)
	var oe *OpenError
	if !errors.As(err, &oe) {
		t.Fatalf("%v", err)
	}
}

type refuses struct{}

func (refuses) Bundle(context.Context, string) ([]byte, string, bool, error) {
	return nil, "", false, errors.New("down")
}
func (refuses) BundleAt(context.Context, int64) ([]byte, error) { return nil, errors.New("down") }

type bytesOf string

func (b bytesOf) Bundle(context.Context, string) ([]byte, string, bool, error) {
	return []byte(b), "", false, nil
}
func (b bytesOf) BundleAt(context.Context, int64) ([]byte, error) { return []byte(b), nil }
