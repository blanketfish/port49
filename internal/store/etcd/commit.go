package etcd

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
)

// put is one write of a transaction, its lease chosen at commit: a zero
// exp is no lease (a mark, a lookup entry, the index record's own rule
// aside), and keep keeps the key's own lease (a receipt's flag).
type put struct {
	key  string
	val  []byte
	exp  time.Time
	keep bool
}

// del is one delete of a transaction; prefix deletes the range.
type del struct {
	key    string
	prefix bool
}

// commit runs one transaction on cli: if every cmp holds, every put and
// del. It reports whether the cmps held. A lease etcd no longer knows (one
// that expired while port49d was paused, or an operator revoked) costs one
// retry on fresh leases (Review Focus 2).
func commit(ctx context.Context, cli clientv3.KV, ls *leases, cmps []clientv3.Cmp, puts []put, dels ...del) (bool, error) {
	ok, _, err := commitRev(ctx, cli, ls, cmps, puts, dels...)
	return ok, err
}

// commitRev is commit, also returning the store revision the transaction
// ran at: when the cmps held, the revision its writes committed at, which
// is every written key's mod_revision.
func commitRev(ctx context.Context, cli clientv3.KV, ls *leases, cmps []clientv3.Cmp, puts []put,
	dels ...del) (bool, int64, error) {
	resp, err := commitTxn(ctx, cli, ls, cmps, puts, dels, nil)
	if err != nil {
		return false, 0, err
	}
	return resp.Succeeded, resp.Header.Revision, nil
}

// commitTxn is commitRev with the else branch's ops, and the whole response
// back: a caller whose ctx is marked idempotent (hedge.go) reads in the else
// branch what a copy of its own transaction wrote, to tell it from another
// request's (ownRedemption, ownSwap).
func commitTxn(ctx context.Context, cli clientv3.KV, ls *leases, cmps []clientv3.Cmp, puts []put,
	dels []del, elses []clientv3.Op) (*clientv3.TxnResponse, error) {
	for attempt := 0; ; attempt++ {
		ops := make([]clientv3.Op, 0, len(puts)+len(dels))
		for _, p := range puts {
			switch {
			case p.keep:
				ops = append(ops, clientv3.OpPut(p.key, string(p.val), clientv3.WithIgnoreLease()))
			case p.exp.IsZero():
				ops = append(ops, clientv3.OpPut(p.key, string(p.val)))
			default:
				id, err := ls.For(ctx, p.exp)
				if err != nil {
					return nil, unavailable(err)
				}
				ops = append(ops, clientv3.OpPut(p.key, string(p.val), clientv3.WithLease(id)))
			}
		}
		for _, d := range dels {
			if d.prefix {
				ops = append(ops, clientv3.OpDelete(d.key, clientv3.WithPrefix()))
			} else {
				ops = append(ops, clientv3.OpDelete(d.key))
			}
		}
		resp, err := cli.Txn(ctx).If(cmps...).Then(ops...).Else(elses...).Commit()
		if isLeaseLost(err) && attempt == 0 {
			ls.Reset()
			continue
		}
		if err != nil {
			return nil, unavailable(err)
		}
		return resp, nil
	}
}

// newNonce is a random per-request value: written into the record a hedged
// transaction creates, it lets a copy that finds the compare failed tell this
// request's own earlier copy from another request's write.
func newNonce() string {
	var b [12]byte
	if _, err := crand.Read(b[:]); err != nil {
		panic(err) // crypto/rand does not fail
	}
	return hex.EncodeToString(b[:])
}

// isLeaseLost is etcd saying a lease the put named is gone: one that
// expired while port49d was paused, or that an operator revoked.
func isLeaseLost(err error) bool { return errors.Is(err, rpctypes.ErrLeaseNotFound) }

// unchanged is the compare that key's mod_revision is still mod; 0 means
// the key is still absent.
func unchanged(key string, mod int64) clientv3.Cmp {
	return clientv3.Compare(clientv3.ModRevision(key), "=", mod)
}

// cas reads key's record, lets f change it, and writes it back only if
// nobody wrote key since the read, reading again on a lost race until one
// write lands or ctx ends. live decides whether a record is present to f:
// one past its expiry is handed over as absent, but its revision is still
// compared. f returns write false to write nothing (its answer stands),
// the expiry the write's lease follows (zero for none), keep to keep the
// key's own lease, or an error to stop.
func cas[R any](ctx context.Context, cli clientv3.KV, ls *leases, key string, live func(R) bool,
	f func(r *R, found bool) (write bool, exp time.Time, keep bool, err error)) error {
	return casAs(ctx, cli, ls, key, key, live, f)
}

// casAs is cas that names a record that does not decode as what, not by
// key: for the records whose key is a jti, a sid or a sub, which no error
// carries (plan 7h).
func casAs[R any](ctx context.Context, cli clientv3.KV, ls *leases, key, what string, live func(R) bool,
	f func(r *R, found bool) (write bool, exp time.Time, keep bool, err error)) error {
	return casAsR(ctx, cli, ls, key, what, casStrict, live, f)
}

// casRepair is casAs for a kept proof: one that does not decode is read as
// absent and written over, which costs its owner one more proof. It is not for
// a mark that something was used, where absent means not used.
func casRepair[R any](ctx context.Context, cli clientv3.KV, ls *leases, key, what string, live func(R) bool,
	f func(r *R, found bool) (write bool, exp time.Time, keep bool, err error)) error {
	return casAsR(ctx, cli, ls, key, what, casRepairAll, live, f)
}

// casAsMint is casAs for a record a mint writes: one that is valid JSON with
// no end time is replaced by the write, so a mint is not refused for it; one
// that does not decode is an error, as for casAs.
func casAsMint[R any](ctx context.Context, cli clientv3.KV, ls *leases, key, what string, live func(R) bool,
	f func(r *R, found bool) (write bool, exp time.Time, keep bool, err error)) error {
	return casAsR(ctx, cli, ls, key, what, casReplaceEmpty, live, f)
}

// casMode is what a cas does with a record it cannot read.
type casMode int

const (
	casStrict       casMode = iota // an error
	casRepairAll                   // read as absent, written over
	casReplaceEmpty                // an error if it does not decode; read as absent, written over, if it has no end time
)

func casAsR[R any](ctx context.Context, cli clientv3.KV, ls *leases, key, what string, mode casMode, live func(R) bool,
	f func(r *R, found bool) (write bool, exp time.Time, keep bool, err error)) error {
	for round := 0; ; round++ {
		if round > 0 {
			if err := casBackoff(ctx, round); err != nil {
				return unavailable(err)
			}
		}
		resp, err := cli.Get(ctx, key)
		if err != nil {
			return unavailable(err)
		}
		var r R
		var mod int64
		found := false
		if len(resp.Kvs) == 1 {
			if err := json.Unmarshal(resp.Kvs[0].Value, &r); err != nil || isUndated(&r) {
				if mode == casStrict || mode == casReplaceEmpty && err != nil {
					return notDecoded(what)
				}
				var zero R
				r, mod, found = zero, resp.Kvs[0].ModRevision, false
			} else {
				mod, found = resp.Kvs[0].ModRevision, live(r)
			}
			if !found {
				var zero R
				r = zero
			}
		}
		write, exp, keep, err := f(&r, found)
		if err != nil || !write {
			return err
		}
		body, err := json.Marshal(r)
		if err != nil {
			return err
		}
		ok, err := commit(ctx, cli, ls, []clientv3.Cmp{unchanged(key, mod)}, []put{{key: key, val: body, exp: exp, keep: keep}})
		if err != nil || ok {
			return err
		}
	}
}

// casBackoffMax bounds the wait between a lost compare and the next read.
const casBackoffMax = 50 * time.Millisecond

// casBackoffDelay is the jittered wait before the read after lost round
// round: half to all of a base that doubles from 2 ms at round 1, never
// above casBackoffMax.
func casBackoffDelay(round int) time.Duration {
	d := min(time.Millisecond<<min(round, 6), casBackoffMax)
	return d/2 + rand.N(d/2+1)
}

// casBackoff sleeps a jittered time whose base doubles from 2 ms (the first
// lost round is round 1) up to casBackoffMax, so writers of one hot key
// spread out instead of spinning on each other. It ends early with ctx's error.
func casBackoff(ctx context.Context, round int) error {
	t := time.NewTimer(casBackoffDelay(round))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// notDecoded is a record that does not decode, said by what it is alone:
// the decoder's error quotes the stored bytes, and an unvalidated body is
// never logged (Task 7b review).
// errNotDecoded is what notDecoded wraps: a record that does not decode.
var errNotDecoded = errors.New("does not decode")

func notDecoded(what string) error { return fmt.Errorf("etcd: %s %w", what, errNotDecoded) }

// undatable is a record whose presence refuses someone until its end time. A
// record that is valid JSON with no end time ({} or null) cannot be told from
// one past its end, so it is read as one that does not decode.
type undatable interface{ undated() bool }

func isUndated(v any) bool { u, ok := v.(undatable); return ok && u.undated() }

func (r onceRec) undated() bool          { return r.ExpiresAt.IsZero() }
func (r logoutRec) undated() bool        { return r.ExpiresAt.IsZero() || r.At.IsZero() }
func (r supersededRec) undated() bool    { return r.ExpiresAt.IsZero() }
func (r signInAttemptRec) undated() bool { return r.End.IsZero() }
func (r signInTriesRec) undated() bool   { return r.Last.IsZero() }
func (r receiptRec) undated() bool       { return r.RetainUntil.IsZero() }
func (r ownerRec) undated() bool         { return r.ExpiresAt.IsZero() }
func (r expiryRec) undated() bool        { return r.ExpiresAt.IsZero() }
func (r membershipRec) undated() bool    { return r.Principal == "" } // an empty expiry is a record that does not lapse
func (r ledgerRec) undated() bool        { return r == ledgerRec{} }
func (x idxRec) undated() bool           { return len(x.Principals)+len(x.Sids)+len(x.Certs) == 0 }

// getJSON reads key into v; false when it is absent.
func getJSON(ctx context.Context, cli clientv3.KV, key string, v any) (mod int64, ok bool, err error) {
	return getJSONAs(ctx, cli, key, key, v)
}

// getJSONLax is getJSON for a record a mint writes over: one that is valid
// JSON with no end time reads as absent, with its revision; one that does not
// decode is an error.
func getJSONLax(ctx context.Context, cli clientv3.KV, key string, v any) (mod int64, ok bool, err error) {
	resp, err := cli.Get(ctx, key)
	if err != nil {
		return 0, false, unavailable(err)
	}
	if len(resp.Kvs) == 0 {
		return 0, false, nil
	}
	if err := json.Unmarshal(resp.Kvs[0].Value, v); err != nil {
		return resp.Kvs[0].ModRevision, false, notDecoded(key)
	}
	return resp.Kvs[0].ModRevision, !isUndated(v), nil
}

// getJSONAs is getJSON that names a record that does not decode as what.
func getJSONAs(ctx context.Context, cli clientv3.KV, key, what string, v any) (mod int64, ok bool, err error) {
	resp, err := cli.Get(ctx, key)
	if err != nil {
		return 0, false, unavailable(err)
	}
	if len(resp.Kvs) == 0 {
		return 0, false, nil
	}
	if err := json.Unmarshal(resp.Kvs[0].Value, v); err != nil || isUndated(v) {
		// The revision comes back with the error, so a caller that may write
		// over the record can.
		return resp.Kvs[0].ModRevision, false, notDecoded(what)
	}
	return resp.Kvs[0].ModRevision, true, nil
}

// chunked calls f on ops in transactions of at most maxTxnOps: etcd's
// default --max-txn-ops is 128.
func chunked(ctx context.Context, cli clientv3.KV, ops []clientv3.Op, f func(*clientv3.TxnResponse)) error {
	for len(ops) > 0 {
		n := min(len(ops), maxTxnOps)
		resp, err := cli.Txn(ctx).Then(ops[:n]...).Commit()
		if err != nil {
			return unavailable(err)
		}
		if f != nil {
			f(resp)
		}
		ops = ops[n:]
	}
	return nil
}

const maxTxnOps = 64

func (r membershipKeyRec) undated() bool { return len(r.Claimants) == 0 && r.RefusedAt.IsZero() }
