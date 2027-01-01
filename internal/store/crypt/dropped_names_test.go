package crypt

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
)

// releasedSecret is the sealed part of a membership as the v0.1.0 release
// reads it: no dropped names.
type releasedSecret struct {
	DN         string    `json:"dn"`
	EntryID    string    `json:"entry_id"`
	Username   string    `json:"username"`
	GroupDNs   []string  `json:"group_dns"`
	GroupNames []string  `json:"group_names"`
	MapKeys    []string  `json:"map_keys"`
	Refused    bool      `json:"refused"`
	VerifiedAt time.Time `json:"verified_at"`
}

var droppedAt = time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

func droppedMembership() store.Membership {
	return store.Membership{Principal: "user:alice@corp.example.com", DN: "CN=Alice,DC=corp", Username: "alice",
		GroupDNs:   []string{"cn=contractors,ou=groups,dc=corp", "cn=secret-group,dc=corp"},
		GroupNames: []string{"secret-group"}, VerifiedAt: droppedAt}
}

func droppedStore() (store.Store, *memory.Store) {
	inner := memory.New(func() time.Time { return droppedAt })
	return Wrap(inner, keys(), prometheus.NewCounterVec(prometheus.CounterOpts{Name: "t"}, []string{"record"})), inner
}

// The dropped names are sealed with the rest of the membership and come back.
func TestDroppedNamesAreSealedWithTheMembership(t *testing.T) {
	ctx := context.Background()
	s, inner := droppedStore()
	m := droppedMembership()
	m.DroppedNames = []string{"contractors"}
	if err := s.PutMembership(ctx, m, time.Hour); err != nil {
		t.Fatal(err)
	}
	raw, err := inner.GetMembership(ctx, m.Principal)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw.DroppedNames) != 0 || len(raw.GroupNames) != 0 {
		t.Errorf("the backend holds names in the clear: %+v", raw)
	}
	got, err := s.GetMembership(ctx, m.Principal)
	if err != nil || !slices.Equal(got.DroppedNames, []string{"contractors"}) || !slices.Equal(got.GroupNames, m.GroupNames) {
		t.Fatalf("%+v %v", got, err)
	}
}

// A record the v0.1.0 release wrote opens, with no dropped names.
func TestAMembershipOfTheReleaseOpensWithNoDroppedNames(t *testing.T) {
	ctx := context.Background()
	b, err := os.ReadFile("testdata/membership_v010.json")
	if err != nil {
		t.Fatal(err)
	}
	var raw store.Membership
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	s, inner := droppedStore()
	if err := inner.PutMembership(ctx, raw, time.Hour); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetMembership(ctx, raw.Principal)
	want := droppedMembership()
	if err != nil || got.Username != want.Username || !slices.Equal(got.GroupDNs, want.GroupDNs) ||
		!slices.Equal(got.GroupNames, want.GroupNames) || len(got.DroppedNames) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}

// A record with dropped names still decodes as the release reads it, and
// gives the same groups: the field is one it does not look at.
func TestAMembershipWithDroppedNamesReadsAsTheReleaseDoes(t *testing.T) {
	ctx := context.Background()
	s, inner := droppedStore()
	m := droppedMembership()
	m.DroppedNames = []string{"contractors"}
	if err := s.PutMembership(ctx, m, time.Hour); err != nil {
		t.Fatal(err)
	}
	raw, err := inner.GetMembership(ctx, m.Principal)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := keys().OpenBound(raw.Sealed, membershipAAD(m.Principal))
	if err != nil {
		t.Fatal(err)
	}
	var old releasedSecret
	if err := json.Unmarshal(plain, &old); err != nil {
		t.Fatal(err)
	}
	if old.Username != "alice" || !slices.Equal(old.GroupDNs, m.GroupDNs) || !slices.Equal(old.GroupNames, m.GroupNames) ||
		!old.VerifiedAt.Equal(droppedAt) {
		t.Errorf("%+v", old)
	}
}
