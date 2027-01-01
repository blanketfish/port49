package broker

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/guard"
)

// noReplace is a store whose read of a logout fails as etcd's does when it
// refuses the write that replaces an unreadable record.
type noReplace struct{ store.Store }

func (noReplace) GetLogout(context.Context, string) (store.Logout, error) {
	return store.Logout{}, fmt.Errorf("etcd: logout record does not decode (key_sha256 0): it could not be replaced: %w", store.ErrRefused)
}

// When etcd refuses the replacement, the decision record says store_unavailable
// with store_call read_logouts and store_outcome refused; the operator page
// names those fields, not the store's own error text, which no log holds.
func TestTheLogNamesARefusedReplacementByItsFields(t *testing.T) {
	f := newFixture(t, 8)
	iss := f.withOIDC(t)
	var said bytes.Buffer
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	f.b.Store = guard.Wrap(noReplace{f.b.Store}, guard.Config{Proc: "port49-broker", Component: "broker", CallTimeout: time.Second,
		BulkTimeout: time.Second, Failures: 5, OpenFor: time.Second, Now: time.Now,
		MaxInFlight: map[guard.Pool]int{guard.Token: 8, guard.Context: 8, guard.Bulk: 2}, Say: func(l string) { fmt.Fprintln(&said, l) }})
	for range 10 {
		f.bearer(context.Background(), "POST", "/v1/tokens", mintLeaf1, f.idToken(t, iss, nil))
	}
	recs := f.records(t)
	last := recs[len(recs)-1]
	if last["reason"] != "store_unavailable" || last["store_call"] != "read_logouts" || last["store_outcome"] != "refused" {
		t.Fatalf("the decision record: reason %v, store_call %v, store_outcome %v", last["reason"], last["store_call"], last["store_outcome"])
	}
	if all := said.String() + fmt.Sprint(recs); strings.Contains(all, "could not be replaced") {
		t.Fatal("the store's own error text is in a log")
	}
}
