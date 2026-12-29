package storetest

import (
	"context"
	"net/netip"
	"sort"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

var ku0 = time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)

func kuUse(device, keyRef string, version int, server string, at time.Time) store.KeyUse {
	return store.KeyUse{Device: device, KeyRef: keyRef, Version: version, Server: server,
		Addr: netip.MustParseAddr("192.0.2.1"), At: at}
}

func kuRead(t *testing.T, s store.KeyUses) ([]store.KeyUse, []store.KeyReporter) {
	t.Helper()
	us, rs, err := s.KeyUses(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(us, func(i, j int) bool {
		a, b := us[i], us[j]
		if a.KeyRef != b.KeyRef {
			return a.KeyRef < b.KeyRef
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		if a.Addr != b.Addr {
			return a.Addr.Less(b.Addr)
		}
		return a.Server < b.Server
	})
	return us, rs
}

// RunKeyUses runs every key-use property against a fresh store from mk.
func RunKeyUses(t *testing.T, mk func(t *testing.T) store.KeyUses) {
	for _, p := range []struct {
		name string
		f    func(*testing.T, store.KeyUses)
	}{
		{"UsesOfTwoServersAreBothKept", UsesOfTwoServersAreBothKept},
		{"APutReplacesTheServersOwnUse", APutReplacesTheServersOwnUse},
		{"DropKeyVersionTakesThatVersionAlone", DropKeyVersionTakesThatVersionAlone},
		{"DropKeyUsesLeavesTheReporters", DropKeyUsesLeavesTheReporters},
		{"PruneTakesOnlyWhatIsOlder", PruneTakesOnlyWhatIsOlder},
		{"NamesWithASlashStayApart", NamesWithASlashStayApart},
		{"ReportersAreKept", ReportersAreKept},
		{"APutReturnsTheRecordItReplaces", APutReturnsTheRecordItReplaces},
		{"TwoAddressesAreTwoRecords", TwoAddressesAreTwoRecords},
		{"TheFirstUseIsNeverMovedLater", TheFirstUseIsNeverMovedLater},
	} {
		t.Run(p.name, func(t *testing.T) { p.f(t, mk(t)) })
	}
}

// UsesOfTwoServersAreBothKept: one device used through two port49d servers
// has two records.
func UsesOfTwoServersAreBothKept(t *testing.T, s store.KeyUses) {
	ctx := context.Background()
	if err := s.PutKeyUses(ctx, []store.KeyUse{
		kuUse("leaf-01", "prod", 2, "aaa-1", ku0),
		kuUse("leaf-01", "prod", 2, "aaa-2", ku0.Add(time.Minute)),
	}); err != nil {
		t.Fatal(err)
	}
	us, _ := kuRead(t, s)
	if len(us) != 2 || us[0].Server != "aaa-1" || us[1].Server != "aaa-2" {
		t.Fatalf("want one record for each server, got %+v", us)
	}
}

// APutReplacesTheServersOwnUse: a later put of the same server, device, key,
// version and address replaces the time.
func APutReplacesTheServersOwnUse(t *testing.T, s store.KeyUses) {
	ctx := context.Background()
	if err := s.PutKeyUses(ctx, []store.KeyUse{kuUse("leaf-01", "prod", 2, "aaa-1", ku0)}); err != nil {
		t.Fatal(err)
	}
	later := kuUse("leaf-01", "prod", 2, "aaa-1", ku0.Add(10*time.Minute))
	if err := s.PutKeyUses(ctx, []store.KeyUse{later}); err != nil {
		t.Fatal(err)
	}
	us, _ := kuRead(t, s)
	if len(us) != 1 || !us[0].At.Equal(later.At) {
		t.Fatalf("want the later use only, got %+v", us)
	}
}

// TwoAddressesAreTwoRecords: a device with two addresses (a pair) on two
// versions at one port49d keeps both uses.
func TwoAddressesAreTwoRecords(t *testing.T, s store.KeyUses) {
	ctx := context.Background()
	a, b := kuUse("fw", "prod", 2, "aaa-1", ku0), kuUse("fw", "prod", 3, "aaa-1", ku0)
	b.Addr = netip.MustParseAddr("192.0.2.2")
	c := kuUse("fw", "prod", 2, "aaa-1", ku0.Add(time.Minute))
	c.Addr = b.Addr
	if err := s.PutKeyUses(ctx, []store.KeyUse{a, b, c}); err != nil {
		t.Fatal(err)
	}
	us, _ := kuRead(t, s)
	if len(us) != 3 {
		t.Fatalf("want a record for each address and version, got %+v", us)
	}
}

// TheFirstUseIsNeverMovedLater: a put with a later First, or none, keeps the
// stored one; a put with an earlier First lowers it; At always follows the put.
func TheFirstUseIsNeverMovedLater(t *testing.T, s store.KeyUses) {
	ctx := context.Background()
	put := func(at, first time.Time) {
		t.Helper()
		u := kuUse("leaf-01", "prod", 3, "aaa-1", at)
		u.First = first
		if err := s.PutKeyUses(ctx, []store.KeyUse{u}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(at, first time.Time) {
		t.Helper()
		us, _ := kuRead(t, s)
		if len(us) != 1 || !us[0].At.Equal(at) || !us[0].First.Equal(first) {
			t.Fatalf("want at %v first %v, got %+v", at, first, us)
		}
	}
	put(ku0, ku0.Add(-time.Hour))
	check(ku0, ku0.Add(-time.Hour))
	put(ku0.Add(time.Hour), ku0.Add(time.Minute)) // a restart: its own first is later
	check(ku0.Add(time.Hour), ku0.Add(-time.Hour))
	put(ku0.Add(2*time.Hour), time.Time{}) // no first given
	check(ku0.Add(2*time.Hour), ku0.Add(-time.Hour))
	put(ku0.Add(3*time.Hour), ku0.Add(-2*time.Hour)) // an earlier one is the truth
	check(ku0.Add(3*time.Hour), ku0.Add(-2*time.Hour))
	if err := s.DropKeyVersion(ctx, "prod", 3); err != nil { // a version dropped, then declared again
		t.Fatal(err)
	}
	put(ku0.Add(4*time.Hour), ku0.Add(4*time.Hour))
	check(ku0.Add(4*time.Hour), ku0.Add(4*time.Hour))
}

// DropKeyVersionTakesThatVersionAlone: version 1 of a key leaves its version
// 10 and another key's version 1 alone.
func DropKeyVersionTakesThatVersionAlone(t *testing.T, s store.KeyUses) {
	ctx := context.Background()
	if err := s.PutKeyUses(ctx, []store.KeyUse{
		kuUse("a", "prod", 1, "s", ku0),
		kuUse("b", "prod", 10, "s", ku0),
		kuUse("c", "lab", 1, "s", ku0),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.DropKeyVersion(ctx, "prod", 1); err != nil {
		t.Fatal(err)
	}
	us, _ := kuRead(t, s)
	if len(us) != 2 || us[0].Device != "c" || us[1].Device != "b" {
		t.Fatalf("want lab 1 and prod 10 left, got %+v", us)
	}
}

// DropKeyUsesLeavesTheReporters: after a restore the uses go and the servers
// stay known.
func DropKeyUsesLeavesTheReporters(t *testing.T, s store.KeyUses) {
	ctx := context.Background()
	if err := s.PutKeyUses(ctx, []store.KeyUse{kuUse("a", "prod", 1, "s", ku0)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutKeyReporter(ctx, store.KeyReporter{Server: "s", At: ku0, Started: ku0}); err != nil {
		t.Fatal(err)
	}
	if err := s.DropKeyUses(ctx); err != nil {
		t.Fatal(err)
	}
	us, rs := kuRead(t, s)
	if len(us) != 0 || len(rs) != 1 {
		t.Fatalf("want no use and one reporter, got %+v %+v", us, rs)
	}
}

// PruneTakesOnlyWhatIsOlder: a record exactly at its limit stays; each kind
// has its own limit.
func PruneTakesOnlyWhatIsOlder(t *testing.T, s store.KeyUses) {
	ctx := context.Background()
	if err := s.PutKeyUses(ctx, []store.KeyUse{
		kuUse("old", "prod", 1, "s", ku0.Add(-time.Second)),
		kuUse("edge", "prod", 1, "s", ku0),
		kuUse("new", "prod", 1, "s", ku0.Add(time.Second)),
	}); err != nil {
		t.Fatal(err)
	}
	for _, r := range []store.KeyReporter{
		{Server: "gone", At: ku0.Add(-time.Second)},
		{Server: "edge", At: ku0},
	} {
		if _, err := s.PutKeyReporter(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.PruneKeyUses(ctx, ku0, ku0)
	if err != nil || n != 2 {
		t.Fatalf("want 2 deleted, got %d %v", n, err)
	}
	us, rs := kuRead(t, s)
	if len(us) != 2 || us[0].Device != "edge" || us[1].Device != "new" {
		t.Fatalf("uses left: %+v", us)
	}
	if len(rs) != 1 || rs[0].Server != "edge" {
		t.Fatalf("reporters left: %+v", rs)
	}
}

// NamesWithASlashStayApart: a device "a/b" is not device "a" of a server "b".
func NamesWithASlashStayApart(t *testing.T, s store.KeyUses) {
	ctx := context.Background()
	if err := s.PutKeyUses(ctx, []store.KeyUse{
		kuUse("a/b", "prod", 1, "s", ku0),
		kuUse("a", "prod", 1, "b/s", ku0),
	}); err != nil {
		t.Fatal(err)
	}
	us, _ := kuRead(t, s)
	if len(us) != 2 {
		t.Fatalf("want two records, got %+v", us)
	}
	got := map[[2]string]bool{}
	for _, u := range us {
		got[[2]string{u.Device, u.Server}] = true
	}
	if !got[[2]string{"a/b", "s"}] || !got[[2]string{"a", "b/s"}] {
		t.Fatalf("names changed on the way: %+v", us)
	}
	if err := s.DropKeyVersion(ctx, "pro/d", 1); err != nil {
		t.Fatal(err)
	}
	if us, _ := kuRead(t, s); len(us) != 2 {
		t.Fatalf("a key name with a slash took other keys: %+v", us)
	}
}

// ReportersAreKept: a put replaces the server's record, and Stopped is kept.
func ReportersAreKept(t *testing.T, s store.KeyUses) {
	ctx := context.Background()
	if _, err := s.PutKeyReporter(ctx, store.KeyReporter{Server: "s", At: ku0, Started: ku0}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutKeyReporter(ctx, store.KeyReporter{Server: "s", At: ku0.Add(time.Minute), Started: ku0, Stopped: true}); err != nil {
		t.Fatal(err)
	}
	_, rs := kuRead(t, s)
	if len(rs) != 1 || !rs[0].At.Equal(ku0.Add(time.Minute)) || !rs[0].Started.Equal(ku0) || !rs[0].Stopped {
		t.Fatalf("got %+v", rs)
	}
}

// APutReturnsTheRecordItReplaces: the first put replaces nothing, the next
// returns what the first stored, with its mark, and the mark is read back.
func APutReturnsTheRecordItReplaces(t *testing.T, s store.KeyUses) {
	ctx := context.Background()
	first := store.KeyReporter{Server: "s", At: ku0, Started: ku0, Doubled: ku0.Add(-time.Hour)}
	if got, err := s.PutKeyReporter(ctx, first); err != nil || got != nil {
		t.Fatalf("first put replaced %+v, %v", got, err)
	}
	got, err := s.PutKeyReporter(ctx, store.KeyReporter{Server: "s", At: ku0.Add(time.Minute), Started: ku0.Add(time.Second)})
	if err != nil || got == nil || !got.At.Equal(first.At) || !got.Started.Equal(first.Started) || !got.Doubled.Equal(first.Doubled) {
		t.Fatalf("second put replaced %+v, %v; want %+v", got, err, first)
	}
	if _, rs := kuRead(t, s); len(rs) != 1 || !rs[0].Doubled.IsZero() {
		t.Fatalf("got %+v", rs)
	}
}
