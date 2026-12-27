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
		{"ReportersAreKeptAndDropped", ReportersAreKeptAndDropped},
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

// APutReplacesTheServersOwnUse: a later put of the same server, device, key
// and version replaces the time and the address.
func APutReplacesTheServersOwnUse(t *testing.T, s store.KeyUses) {
	ctx := context.Background()
	if err := s.PutKeyUses(ctx, []store.KeyUse{kuUse("leaf-01", "prod", 2, "aaa-1", ku0)}); err != nil {
		t.Fatal(err)
	}
	later := kuUse("leaf-01", "prod", 2, "aaa-1", ku0.Add(10*time.Minute))
	later.Addr = netip.MustParseAddr("192.0.2.9")
	if err := s.PutKeyUses(ctx, []store.KeyUse{later}); err != nil {
		t.Fatal(err)
	}
	us, _ := kuRead(t, s)
	if len(us) != 1 || !us[0].At.Equal(later.At) || us[0].Addr != later.Addr {
		t.Fatalf("want the later use only, got %+v", us)
	}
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
	if err := s.PutKeyReporter(ctx, store.KeyReporter{Server: "s", At: ku0, Started: ku0}); err != nil {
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
		if err := s.PutKeyReporter(ctx, r); err != nil {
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

// ReportersAreKeptAndDropped: a put replaces the server's record; a drop
// removes it and a second drop is no error.
func ReportersAreKeptAndDropped(t *testing.T, s store.KeyUses) {
	ctx := context.Background()
	if err := s.PutKeyReporter(ctx, store.KeyReporter{Server: "s", At: ku0, Started: ku0}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutKeyReporter(ctx, store.KeyReporter{Server: "s", At: ku0.Add(time.Minute), Started: ku0}); err != nil {
		t.Fatal(err)
	}
	_, rs := kuRead(t, s)
	if len(rs) != 1 || !rs[0].At.Equal(ku0.Add(time.Minute)) || !rs[0].Started.Equal(ku0) {
		t.Fatalf("got %+v", rs)
	}
	for range 2 {
		if err := s.DropKeyReporter(ctx, "s"); err != nil {
			t.Fatal(err)
		}
	}
	if _, rs := kuRead(t, s); len(rs) != 0 {
		t.Fatalf("got %+v", rs)
	}
}
