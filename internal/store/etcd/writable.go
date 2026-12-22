package etcd

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
)

// ProbeWrites asks etcd whether it takes port49d's writes and answers the
// reads a token login makes, and writes nothing (spec §13, decision 35, the
// write probe; issues #227, #236). It is one transaction that puts a key in
// each family the daemon writes and reads one absent key in each family a
// token login reads (probeReads), under a compare that is never true. etcd
// checks the space quota, the alarms and the role's permission on every op
// before it evaluates the compare, so the answer is a real write's or read's:
//
//   - nil: etcd would take a write in every family;
//   - ErrNoSpace or ErrCorrupt (each with store.ErrUnavailable): the alarm
//     named refuses every write while reads are answered;
//   - ErrRefused: the role may not write a family or read a key a login
//     reads. etcd's refusal does not say which (RefusedProbeGrant does);
//   - store.ErrUnavailable alone: no answer within ctx's deadline, or an
//     outage.
//
// An accepted probe adds no revision and no key, and costs one raft log
// entry. A second copy changes nothing either, so it is re-sent on another
// member as a login's write is (hedge.go). A refusal of the probe is not
// told to OnWriteRefused's listener, which would only probe again.
func (s *Store) ProbeWrites(ctx context.Context, scope Scope) error {
	ops := s.k.probeOps(scope)
	never := clientv3.Compare(clientv3.CreateRevision(s.k.family(daemonWrites[0])+"_probe"), "<", 0)
	_, err := s.tok.Txn(probing(idempotent(ctx))).If(never).Then(ops...).Commit()
	return unavailable(err)
}

// probeReads are the keys the write probe reads (spec §13, decision 35; issue
// #236): one absent key in each family every token login reads, and
// meta/witness; the revocation marks only in a shared keyspace, where a login
// compares them. Single keys: a range would walk the whole family.
func (k keys) probeReads(scope Scope) []string {
	out := []string{k.family(famToken) + "_probe", k.family(famReceipt) + "_probe",
		k.family(famContext) + "_probe", k.family(famIndexed) + "_probe", k.meta("witness")}
	if scope == ScopeShared {
		out = append(out, k.family(famMark)+"_probe")
	}
	return out
}

// namedReads are the reads checked without closing (NamedGrants): a replay's
// lookup families and the policy blobs.
func (k keys) namedReads() []string {
	return []string{k.family(famByPrincipal) + "_probe", k.family(famBySid) + "_probe",
		k.family(famByCert) + "_probe", k.family(famBlob) + "_probe"}
}

func getKey(key string) clientv3.Op { return clientv3.OpGet(key, clientv3.WithKeysOnly()) }

// probeOps are the probe's puts, then its reads.
func (k keys) probeOps(scope Scope) []clientv3.Op {
	ops := make([]clientv3.Op, 0, len(daemonWrites)+6)
	for _, fam := range daemonWrites {
		ops = append(ops, clientv3.OpPut(k.family(fam)+"_probe", ""))
	}
	for _, key := range k.probeReads(scope) {
		ops = append(ops, getKey(key))
	}
	return ops
}

func (k keys) namedOps() []clientv3.Op {
	var ops []clientv3.Op
	for _, key := range k.namedReads() {
		ops = append(ops, getKey(key))
	}
	return ops
}

// ErrNoRole is RefusedProbeGrant's answer when etcd refuses even meta/ping,
// the one key every role may read: the user has probably lost its role, and
// no single grant is the one to name.
var ErrNoRole = errors.New("etcd refuses even the one key every role may read")

// RefusedOp is the one op of the write probe that etcd's roles refuse, as the
// daemon's grant that holds it; Writing says whether the op was a put.
type RefusedOp struct {
	Grant   Grant
	Writing bool
}

// grantOf is the daemon's grant in scope that holds key.
func (s *Store) grantOf(scope Scope, key string) (Grant, bool) {
	for _, g := range rolesFor(s.k, scope) {
		if g.Role != RoleDaemon {
			continue
		}
		if g.RangeEnd == "" && g.Key == key || g.RangeEnd != "" && key >= g.Key && key < g.RangeEnd {
			return g, true
		}
	}
	return Grant{}, false
}

// RefusedProbeGrant is called only after ProbeWrites was refused by the
// roles. It tries each put and each read of the probe alone, in the probe's
// order, and returns the first one the roles refuse, with ok true. It names
// a grant and decides nothing: an outage on any call is returned as it is,
// and a probe whose every part is answered names nothing. At most about 15
// calls, and only while a probe is refused.
func (s *Store) RefusedProbeGrant(ctx context.Context, scope Scope) (RefusedOp, bool, error) {
	// The puts below compare on meta/ping. If even that is refused, the
	// refusal is no grant's: the user has probably lost its role, and the first
	// grant tried would be named wrongly.
	if _, err := s.tok.Get(ctx, s.k.meta("ping"), clientv3.WithKeysOnly()); err != nil {
		if err = unavailable(err); errors.Is(err, ErrRefused) {
			return RefusedOp{}, false, fmt.Errorf("%w: %v", ErrNoRole, err)
		}
		return RefusedOp{}, false, err
	}
	try := func(key string, write bool) (RefusedOp, bool, error) {
		var err error
		if write {
			// The compare reads meta/ping, which the health check proves, so a put
			// is refused only for the write and never for a key the role may not read.
			_, err = s.tok.Txn(probing(ctx)).If(clientv3.Compare(clientv3.CreateRevision(s.k.meta("ping")), "<", 0)).
				Then(clientv3.OpPut(key, "")).Commit()
			err = unavailable(err)
		} else {
			_, err = s.tok.Get(ctx, key, clientv3.WithKeysOnly())
			err = unavailable(err)
		}
		if err == nil {
			return RefusedOp{}, false, nil
		}
		if !errors.Is(err, ErrRefused) {
			return RefusedOp{}, false, err
		}
		g, ok := s.grantOf(scope, key)
		return RefusedOp{Grant: g, Writing: write}, ok, nil
	}
	for _, fam := range daemonWrites {
		if op, ok, err := try(s.k.family(fam)+"_probe", true); ok || err != nil {
			return op, ok, err
		}
	}
	for _, key := range s.k.probeReads(scope) {
		if op, ok, err := try(key, false); ok || err != nil {
			return op, ok, err
		}
	}
	return RefusedOp{}, false, nil
}

// NamedGrants checks the reads that do not close port49d (spec §13, decision
// 35, grants checked without closing): one read-only transaction of
// namedReads, which adds no raft entry and is not told as a refused login write. nil, nil when etcd answers it. When
// the roles refuse it, each key alone, and every refused one is returned as
// its grant. Any other error is returned as it is: an outage names nothing.
func (s *Store) NamedGrants(ctx context.Context) ([]Grant, error) {
	_, err := s.tok.Txn(probing(idempotent(ctx))).Then(s.k.namedOps()...).Commit()
	if err = unavailable(err); err == nil {
		return nil, nil
	} else if !errors.Is(err, ErrRefused) {
		return nil, err
	}
	var out []Grant
	for _, key := range s.k.namedReads() {
		_, err := s.tok.Get(idempotent(ctx), key, clientv3.WithKeysOnly())
		switch err = unavailable(err); {
		case err == nil:
		case errors.Is(err, ErrRefused):
			if g, ok := s.grantOf(ScopeShared, key); ok {
				out = append(out, g)
			}
		default:
			return nil, err
		}
	}
	return out, nil
}

// OnWriteRefused has tell called, on the caller's goroutine, each time etcd
// refuses a write on this store's connections for space (ErrNoSpace), for
// corruption (ErrCorrupt) or by the roles (ErrRefused): a login's write, a
// lease's grant. A probe's refusal is not told, nor is a read's, a request
// too large or a call that got no answer. tell must not block. Nil stops it.
// A store built on a caller's own clients tells nothing.
func (s *Store) OnWriteRefused(tell func(error)) {
	if s.writeRefused == nil {
		return
	}
	if tell == nil {
		s.writeRefused.Store(nil)
		return
	}
	s.writeRefused.Store(&tell)
}

type probingKey struct{}

// probing marks ctx's call as a probe, whose refusal is expected by the code
// that makes it and is told to no one.
func probing(ctx context.Context) context.Context {
	return context.WithValue(ctx, probingKey{}, true)
}

// writeCalls are the calls that write.
var writeCalls = map[string]bool{
	"/etcdserverpb.KV/Put":           true,
	"/etcdserverpb.KV/Txn":           true,
	"/etcdserverpb.KV/DeleteRange":   true,
	"/etcdserverpb.Lease/LeaseGrant": true,
}

// tellRefusedWrites is the client's outermost interceptor: it sees each
// call's one result, after any re-sent copies, and tells to's listener a
// write etcd refused for space, for corruption or by the roles.
func tellRefusedWrites(to *atomic.Pointer[func(error)]) grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn,
		invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		err := invoker(ctx, method, req, reply, cc, opts...)
		if err == nil || to == nil || !writeCalls[method] || ctx.Value(probingKey{}) != nil {
			return err
		}
		tell := to.Load()
		if tell == nil {
			return err
		}
		// The interceptor sees gRPC's status; unavailable reads etcd's errors.
		if said := unavailable(rpctypes.Error(err)); errors.Is(said, ErrNoSpace) || errors.Is(said, ErrCorrupt) ||
			errors.Is(said, ErrRefused) {
			(*tell)(said)
		}
		return err
	}
}
