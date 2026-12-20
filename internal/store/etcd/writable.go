package etcd

import (
	"context"
	"errors"
	"sync/atomic"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
)

// ProbeWrites asks etcd whether it takes port49d's writes, and writes
// nothing (spec §13, decision 35, the write probe; issue #227). It is one
// transaction that puts a key in each family the daemon writes, under a
// compare that is never true. etcd checks the space quota, the alarms and
// the role's permission on every put before it evaluates the compare, so the
// answer is a real write's:
//
//   - nil: etcd would take a write in every family;
//   - ErrNoSpace or ErrCorrupt (each with store.ErrUnavailable): the alarm
//     named refuses every write while reads are answered;
//   - ErrRefused: the role may not write at least one family. etcd's refusal
//     does not say which;
//   - store.ErrUnavailable alone: no answer within ctx's deadline, or an
//     outage.
//
// An accepted probe adds no revision and no key, and costs one raft log
// entry. A second copy changes nothing either, so it is re-sent on another
// member as a login's write is (hedge.go). A refusal of the probe is not
// told to OnWriteRefused's listener, which would only probe again.
func (s *Store) ProbeWrites(ctx context.Context) error {
	ops := make([]clientv3.Op, 0, len(daemonWrites))
	for _, fam := range daemonWrites {
		ops = append(ops, clientv3.OpPut(s.k.family(fam)+"_probe", ""))
	}
	never := clientv3.Compare(clientv3.CreateRevision(s.k.family(daemonWrites[0])+"_probe"), "<", 0)
	_, err := s.tok.Txn(probing(idempotent(ctx))).If(never).Then(ops...).Commit()
	return unavailable(err)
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
