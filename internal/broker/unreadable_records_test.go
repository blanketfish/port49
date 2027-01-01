package broker

import (
	"context"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/store"
)

// damageFamily overwrites every record whose key holds fam with body.
func damageFamily(t *testing.T, raw *clientv3.Client, fam, body string) int {
	t.Helper()
	ctx := context.Background()
	g, err := raw.Get(ctx, "/port49-broker/", clientv3.WithPrefix(), clientv3.WithKeysOnly())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, kv := range g.Kvs {
		if strings.Contains(string(kv.Key), fam) {
			n++
			if _, err := raw.Put(ctx, string(kv.Key), body); err != nil {
				t.Fatal(err)
			}
		}
	}
	return n
}

// A logout that arrives late does not bring back a login that a later logout
// ended, even when the later logout's record is unreadable.
func TestADelayedLogoutDoesNotBringBackAnEndedLogin(t *testing.T) {
	f := newFixture(t, 8)
	iss := f.withOIDC(t)
	_, _, raw, _ := onEtcd(t, f)
	ctx := context.Background()
	delayed := logoutFor(t, f, iss, "", "j-delayed")
	f.advance(65 * time.Second)
	held := f.idToken(t, iss, nil) // a login after the first logout was issued
	f.advance(10 * time.Second)
	if w := f.postLogout(logoutFor(t, f, iss, "", "j-newer")); w.Code != 200 {
		t.Fatal(lshown(w))
	}
	if w := f.bearer(ctx, "POST", "/v1/tokens", mintLeaf1, held); w.Code != 401 {
		t.Fatalf("logged out, yet: %s", shown(w))
	}
	if n := damageFamily(t, raw, "/lo/", "{"); n != 1 {
		t.Fatalf("%d logout records", n)
	}
	f.postLogout(delayed) // arrives before anything has read the unreadable record
	if w := f.bearer(ctx, "POST", "/v1/tokens", mintLeaf1, held); w.Code == 200 {
		t.Fatal("the ended login's token is taken again after the delayed logout")
	}
}

// With one shared store, an unreadable logout ends the person's sign-ins made
// before it was read, and the next sign-in works, whatever the record held.
func TestAPersonSignsInAgainAfterAnUnreadableLogout(t *testing.T) {
	for _, body := range []string{"{", "{}", "null"} {
		f := newFixture(t, 8)
		iss := f.withOIDC(t)
		_, _, raw, _ := onEtcd(t, f)
		ctx := context.Background()
		if w := f.postLogout(logoutFor(t, f, iss, "", "j")); w.Code != 200 {
			t.Fatal(lshown(w))
		}
		if n := damageFamily(t, raw, "/lo/", body); n != 1 {
			t.Fatalf("%d logout records", n)
		}
		f.advance(2 * time.Minute)
		if w := f.bearer(ctx, "POST", "/v1/tokens", mintLeaf1, f.idToken(t, iss, nil)); w.Code != 401 {
			t.Fatalf("%s: a sign-in made before the record was read: %s", body, shown(w))
		}
		for _, d := range []time.Duration{2 * time.Minute, 24 * time.Hour, 72 * time.Hour} {
			f.advance(d)
			if w := f.bearer(ctx, "POST", "/v1/tokens", mintLeaf1, f.idToken(t, iss, nil)); w.Code != 200 {
				t.Errorf("%s: a new sign-in %s later: %s", body, d, shown(w))
			}
		}
	}
}

// A logout reaches the person's token and sessions past an unreadable owner
// or token-index record: it is not answered as done while a token stands.
func TestALogoutIsNotDoneWhileAnUnreadableRecordHidesAToken(t *testing.T) {
	for _, fam := range []string{"/tp/", "/oo/"} {
		for _, body := range []string{"{", "{}"} {
			f := newFixture(t, 8)
			iss := f.withOIDC(t)
			_, sealed, raw, _ := onEtcd(t, f)
			ctx := context.Background()
			k := store.TokenKey{NAS: "leaf1", Username: "alice"}
			if err := sealed.PutOIDCOwner(ctx, store.OIDCKey(store.OIDCSub, iss.URL, "sub-alice"), alicePrincipal, time.Hour); err != nil {
				t.Fatal(err)
			}
			if _, err := sealed.PutToken(ctx, k, store.Token{ID: "tok1", ExpiresAt: f.b.Now().Add(time.Hour),
				Principal: alicePrincipal, Username: "alice", IndexPrincipal: alicePrincipal, IndexTTL: time.Hour}); err != nil {
				t.Fatal(err)
			}
			if n := damageFamily(t, raw, fam, body); n == 0 {
				t.Fatalf("%s: no records of that kind", fam)
			}
			w := f.postLogout(logoutFor(t, f, iss, "", "j"))
			left, err := sealed.Candidates(ctx, k)
			if w.Code == 200 && len(left) > 0 {
				t.Errorf("%s %s: the logout was answered as done and the person's token still stands (%v)", fam, body, err)
			}
		}
	}
}
