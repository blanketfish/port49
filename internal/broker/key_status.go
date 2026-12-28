package broker

import (
	"context"
	"net/http"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/keystatus"
	"github.com/blanketfish/port49/internal/policy"
)

// keyStatus answers GET /v1/keys/status (spec §10; decision 83): how far a
// change to a new key is, from the records the port49d servers store, the
// policy and inventory in force, and the clock. It is a read: the right
// read_key_status and no touch. The answer holds device names, key names,
// version numbers, times and the names of the port49d hosts, never an address
// or a secret_ref. It is a report of the broker's store, not of a login, and a
// login never waits for it.
func (b *Broker) keyStatus(w http.ResponseWriter, r *http.Request) {
	c, ok := b.authenticate(w, r, decision.EventReadKeyStatus, "read nothing")
	if !ok {
		return
	}
	rec := decision.Record{TS: b.Now(), Event: decision.EventReadKeyStatus, Principal: c.principal}
	if !b.adminRight(w, r, c, rec, []string{policy.RightReadKeyStatus}, "reading how far a key change is") {
		return
	}
	unavailable := func(cause error) {
		if cause != nil {
			b.logf("broker: the records of which key each device used could not be read for %s: %v", c.principal, cause)
		}
		w.Header().Set("Retry-After", "10")
		writeError(w, http.StatusServiceUnavailable, string(decision.StoreUnavailable),
			"the records of which key each device uses can't be read; try again")
	}
	if b.KeyUse == nil {
		unavailable(nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), holdTimeout)
	defer cancel()
	uses, reporters, err := b.KeyUse.KeyUses(ctx)
	if err != nil {
		unavailable(err)
		return
	}
	now := b.Now()
	in := keystatus.Input{Uses: uses, Reporters: reporters, Now: now, OneRegion: b.KeyUseOneRegion, InMemory: b.KeyUseInMemory}
	p := b.Policy.Load()
	if p == nil {
		// Not "no keys": the broker has no policy yet, and an empty tally would say there is nothing to rotate.
		// The field is nil only until the first policy load, which a running broker has done, so no test reaches this guard.
		w.Header().Set("Retry-After", "10")
		writeError(w, http.StatusServiceUnavailable, "policy_unavailable",
			"this broker has no policy loaded yet, so it can't say which keys the devices should use; try again shortly")
		return
	}
	if p.KeysDeclared() {
		devices, tls, keys := keystatus.FromPolicy(p, now)
		in.Devices, in.TLS, in.Keys = devices, len(tls), keys
	}
	writeJSON(w, http.StatusOK, keystatus.Count(in))
}
