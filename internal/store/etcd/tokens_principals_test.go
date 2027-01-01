package etcd

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
)

// TokenPrincipals names each principal once across pages of the index, one
// who holds more tokens than a page included, and skips an entry it cannot parse.
func TestTokenPrincipalsReadsEveryPage(t *testing.T) {
	ctx := context.Background()
	cli := etcdtest.Client(t)
	s := newStore(cli, cli, Config{Prefix: etcdtest.Prefix(), Now: func() time.Time { return t0 }})
	put := func(principal string, n int) {
		for i := 0; i < n; i++ {
			k := store.TokenKey{NAS: fmt.Sprintf("dev-%04d", i), Username: principal}
			if _, err := s.PutToken(ctx, k, store.Token{ID: "t", Secret: []byte("s"), Kind: store.KindLogin,
				ExpiresAt: t0.Add(time.Hour), IndexPrincipal: principal, IndexTTL: time.Hour}); err != nil {
				t.Fatal(err)
			}
		}
	}
	put("user:alice", 620)
	put("user:bob", 1)
	put("user:carol", 3)
	if _, err := s.tok.Put(ctx, s.k.tokenIndex(famTokByPrin, "user:bob")+"%zz/x", "{}"); err != nil {
		t.Fatal(err)
	}
	got, err := s.TokenPrincipals(ctx)
	if want := []string{"user:alice", "user:bob", "user:carol"}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v (%v), want %v", got, err, want)
	}
}
