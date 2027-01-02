package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

var cr0 = time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)

// RunCertRecords runs every certificate-record property against a fresh store.
func RunCertRecords(t *testing.T, mk func(t *testing.T) store.CertRecords) {
	for _, p := range []struct {
		name string
		f    func(*testing.T, store.CertRecords)
	}{
		{"APutIsListedWithItsVersion", CertPutIsListed},
		{"APutReplacesTheRecord", CertPutReplaces},
		{"ADeleteHoldsOnlyAtTheVersionRead", CertDeleteHoldsAtVersion},
		{"ADeleteAfterAnyWriteIsRefused", CertDeleteAfterWriteRefused},
		{"ASwapHoldsOnlyAtTheVersionRead", CertSwapHoldsAtVersion},
		{"DeletingARecordThatIsGoneIsNoError", CertDeleteGone},
		{"KeysWithSeparatorsStayApart", CertKeysStayApart},
		{"TheListIsPagedWhole", CertListWhole},
	} {
		t.Run(p.name, func(t *testing.T) { p.f(t, mk(t)) })
	}
}

func certList(t *testing.T, s store.CertRecords) map[string]store.CertRecord {
	t.Helper()
	recs, err := s.ListCertRecords(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]store.CertRecord{}
	for _, r := range recs {
		out[r.Key] = r
	}
	return out
}

func certPut(t *testing.T, s store.CertRecords, key, body string, at time.Time) {
	t.Helper()
	if err := s.PutCertRecord(context.Background(), store.CertRecord{Key: key, Sealed: []byte(body), WrittenAt: at}); err != nil {
		t.Fatal(err)
	}
}

func CertPutIsListed(t *testing.T, s store.CertRecords) {
	certPut(t, s, store.CertKey("CN=ca", "64"), "one", cr0)
	got := certList(t, s)[store.CertKey("CN=ca", "64")]
	if string(got.Sealed) != "one" || !got.WrittenAt.Equal(cr0) || got.Version == 0 {
		t.Fatalf("%+v", got)
	}
}

func CertPutReplaces(t *testing.T, s store.CertRecords) {
	k := store.CertKey("CN=ca", "64")
	certPut(t, s, k, "one", cr0)
	v1 := certList(t, s)[k].Version
	certPut(t, s, k, "two", cr0.Add(time.Minute))
	got := certList(t, s)
	if len(got) != 1 || string(got[k].Sealed) != "two" || !got[k].WrittenAt.Equal(cr0.Add(time.Minute)) || got[k].Version == v1 {
		t.Fatalf("%+v (first version %d)", got, v1)
	}
}

func CertDeleteHoldsAtVersion(t *testing.T, s store.CertRecords) {
	k := store.CertKey("CN=ca", "64")
	certPut(t, s, k, "one", cr0)
	if err := s.DeleteCertRecord(context.Background(), k, certList(t, s)[k].Version); err != nil {
		t.Fatal(err)
	}
	if len(certList(t, s)) != 0 {
		t.Fatal("the record is still there")
	}
}

// The mint writes the record again between the runner's read and its delete:
// the delete must leave it.
func CertDeleteAfterWriteRefused(t *testing.T, s store.CertRecords) {
	k := store.CertKey("CN=ca", "64")
	certPut(t, s, k, "one", cr0)
	read := certList(t, s)[k].Version
	certPut(t, s, k, "one", cr0.Add(time.Hour))
	if err := s.DeleteCertRecord(context.Background(), k, read); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("DeleteCertRecord after a write = %v, want ErrConflict", err)
	}
	if _, ok := certList(t, s)[k]; !ok {
		t.Fatal("the record a mint wrote was deleted")
	}
}

func CertSwapHoldsAtVersion(t *testing.T, s store.CertRecords) {
	ctx := context.Background()
	k := store.CertKey("CN=ca", "64")
	certPut(t, s, k, "one", cr0)
	r := certList(t, s)[k]
	r.Sealed = []byte("again")
	if err := s.SwapCertRecord(ctx, r); err != nil {
		t.Fatal(err)
	}
	got := certList(t, s)[k]
	if string(got.Sealed) != "again" || !got.WrittenAt.Equal(cr0) {
		t.Fatalf("after the swap: %+v, want the new body and the old time", got)
	}
	if err := s.SwapCertRecord(ctx, r); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a swap at an old version = %v, want ErrConflict", err)
	}
	if err := s.SwapCertRecord(ctx, store.CertRecord{Key: "gone", Sealed: []byte("x"), Version: 1}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a swap of a record that is not there = %v, want ErrConflict", err)
	}
}

func CertDeleteGone(t *testing.T, s store.CertRecords) {
	if err := s.DeleteCertRecord(context.Background(), "nothing", 7); err != nil {
		t.Fatal(err)
	}
}

func CertKeysStayApart(t *testing.T, s store.CertRecords) {
	a, b := store.CertKey("CN=a/b", "1"), store.CertKey("CN=a", "b/1")
	certPut(t, s, a, "A", cr0)
	certPut(t, s, b, "B", cr0)
	got := certList(t, s)
	if len(got) != 2 || string(got[a].Sealed) != "A" || string(got[b].Sealed) != "B" {
		t.Fatalf("%+v", got)
	}
}

func CertListWhole(t *testing.T, s store.CertRecords) {
	for i := 0; i < 1300; i++ {
		certPut(t, s, store.CertKey("CN=ca", string(rune('a'+i%26))+time.Duration(i).String()), "x", cr0)
	}
	if n := len(certList(t, s)); n != 1300 {
		t.Fatalf("listed %d, want 1300", n)
	}
}
