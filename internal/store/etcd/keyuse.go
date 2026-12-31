package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/store"
)

// Which key version each device used (store.KeyUses). Two kinds of record,
// both JSON, in the clear, with no lease: the broker deletes old ones
// (PruneKeyUses), because records that live for 90 days and are written
// again every ten minutes would leave a lease for each.
//
//	ku/d/<key_ref>/<version>/<device>/<addr>/<server>   {"at": ..., "first": ...}
//	ku/s/<server>                                       {"at": ..., "started": ..., "stopped": ...}
//
// Every call is made with probing(ctx): a refusal of a report is expected
// where an older role lacks the grant (daemonReports), and is told to no one,
// so it never starts the probes that can close port49d's listeners.

var _ store.KeyUses = (*Store)(nil)

const keyUsePage = 1000

type keyUseRec struct {
	At    time.Time `json:"at"`
	First time.Time `json:"first"`
}

type keyReporterRec struct {
	At      time.Time `json:"at"`
	Started time.Time `json:"started"`
	Stopped bool      `json:"stopped,omitempty"`
	Doubled time.Time `json:"doubled,omitzero"`
}

// keyUseErr is unavailable for a report: a refusal means a missing grant, so
// only a permission denied stays ErrRefused. A login that etcd rejects (an
// expired or wrong token) is a failure to reach it, and port49d must not tell
// anyone to add a grant that is not missing.
func keyUseErr(err error) error {
	if errors.Is(err, rpctypes.ErrAuthFailed) || errors.Is(err, rpctypes.ErrUserEmpty) || errors.Is(err, rpctypes.ErrInvalidAuthToken) {
		return fmt.Errorf("%w: %v", store.ErrUnavailable, err)
	}
	return unavailable(err)
}

// keyUseBatch is how many uses one read and one guarded write carry: etcd's default
// limit of operations in a transaction is 128 in each of compares, writes and reads.
const keyUseBatch = 128

// afterKeyUsePutRead runs between a put's read and its guarded write, for a
// test that changes a record there.
var afterKeyUsePutRead func()

// keyUsePutTries is how often a put reads again after another write got in
// between: only a delete (a prune, a version dropped) can, since each server
// writes its own records.
const keyUsePutTries = 3

// afterKeyUseRead runs between PruneKeyUses's read and its deletes, for a test
// that writes there. A package variable: not safe for a test under t.Parallel.
var afterKeyUseRead func()

// KeyUseGrant is the grant that lets port49d report which key version each
// device used. It is printed by 'port49d store-roles' and never required at
// the start; GrantLine says the command that adds it.
func (s *Store) KeyUseGrant() Grant {
	p := s.k.family(famKeyUse)
	return Grant{Role: RoleDaemon, Key: p, RangeEnd: clientv3.GetPrefixRangeEnd(p), Write: true}
}

// PutKeyUses writes each use and keeps the earlier First of it and of the
// record it replaces, so a restart, or a pass that failed, never moves a first
// use later. A chunk is read in one transaction and written in a second that
// holds only if none of its keys changed since.
func (s *Store) PutKeyUses(ctx context.Context, us []store.KeyUse) error {
	for len(us) > 0 {
		n := min(len(us), keyUseBatch)
		if err := s.putKeyUses(probing(ctx), us[:n]); err != nil {
			return err
		}
		us = us[n:]
	}
	return nil
}

func (s *Store) putKeyUses(ctx context.Context, us []store.KeyUse) error {
	keys := make([]string, len(us))
	gets := make([]clientv3.Op, len(us))
	for i, u := range us {
		keys[i] = s.k.keyUse(u)
		gets[i] = clientv3.OpGet(keys[i])
	}
	for try := 0; try < keyUsePutTries; try++ {
		resp, err := s.tok.Txn(ctx).Then(gets...).Commit()
		if err != nil {
			return keyUseErr(err)
		}
		if afterKeyUsePutRead != nil {
			afterKeyUsePutRead()
		}
		cmps := make([]clientv3.Cmp, len(us))
		puts := make([]clientv3.Op, len(us))
		for i, u := range us {
			first := u.First
			if first.IsZero() || first.After(u.At) {
				first = u.At
			}
			cmps[i] = clientv3.Compare(clientv3.CreateRevision(keys[i]), "=", 0)
			if kvs := resp.Responses[i].GetResponseRange().GetKvs(); len(kvs) > 0 {
				cmps[i] = unchanged(keys[i], kvs[0].ModRevision)
				var old keyUseRec
				if json.Unmarshal(kvs[0].Value, &old) == nil && !old.First.IsZero() && old.First.Before(first) {
					first = old.First
				}
			}
			body, err := json.Marshal(keyUseRec{At: u.At, First: first})
			if err != nil {
				return err
			}
			puts[i] = clientv3.OpPut(keys[i], string(body))
		}
		done, err := s.tok.Txn(ctx).If(cmps...).Then(puts...).Commit()
		if err != nil {
			return keyUseErr(err)
		}
		if done.Succeeded {
			return nil
		}
	}
	return keyUseErr(errors.New("key-use records changed under the write three times"))
}

func (s *Store) PutKeyReporter(ctx context.Context, r store.KeyReporter) (*store.KeyReporter, error) {
	body, err := json.Marshal(keyReporterRec{At: r.At, Started: r.Started, Stopped: r.Stopped, Doubled: r.Doubled})
	if err != nil {
		return nil, err
	}
	resp, err := s.tok.Put(probing(ctx), s.k.keyReporter(r.Server), string(body), clientv3.WithPrevKV())
	if err != nil {
		return nil, keyUseErr(err)
	}
	if resp.PrevKv == nil {
		return nil, nil
	}
	var old keyReporterRec
	if json.Unmarshal(resp.PrevKv.Value, &old) != nil {
		return nil, nil // a record that does not parse is no evidence
	}
	return &store.KeyReporter{Server: r.Server, At: old.At, Started: old.Started, Stopped: old.Stopped, Doubled: old.Doubled}, nil
}

func (s *Store) DropKeyVersion(ctx context.Context, keyRef string, version int) error {
	_, err := s.tok.Delete(probing(ctx), s.k.keyUseVersion(keyRef, version), clientv3.WithPrefix())
	return keyUseErr(err)
}

func (s *Store) DropKeyUses(ctx context.Context) error {
	_, err := s.tok.Delete(probing(ctx), s.k.keyUseDevices(), clientv3.WithPrefix())
	return keyUseErr(err)
}

// scanKeyUse reads every key under prefix in pages, all at the revision of
// the first page of the call that holds rev (0 starts one), and hands each to f.
func (s *Store) scanKeyUse(ctx context.Context, prefix string, rev *int64, f func(*mvccpb.KeyValue)) error {
	end := clientv3.GetPrefixRangeEnd(prefix)
	from := prefix
	for {
		opts := []clientv3.OpOption{clientv3.WithRange(end), clientv3.WithLimit(keyUsePage)}
		if *rev != 0 {
			opts = append(opts, clientv3.WithRev(*rev))
		}
		resp, err := s.tok.Get(probing(ctx), from, opts...)
		if err != nil {
			return keyUseErr(err)
		}
		if *rev == 0 {
			*rev = resp.Header.Revision
		}
		for _, kv := range resp.Kvs {
			f(kv)
		}
		if !resp.More || len(resp.Kvs) == 0 {
			return nil
		}
		from = string(resp.Kvs[len(resp.Kvs)-1].Key) + "\x00"
	}
}

// keyUseOf reads one use record. ok is false for a key or value that does
// not parse, which the caller skips.
func (s *Store) keyUseOf(kv *mvccpb.KeyValue) (store.KeyUse, bool) {
	parts := strings.Split(strings.TrimPrefix(string(kv.Key), s.k.keyUseDevices()), "/")
	if len(parts) != 5 {
		return store.KeyUse{}, false
	}
	var name [5]string
	for i, p := range parts {
		v, err := url.PathUnescape(p)
		if err != nil {
			return store.KeyUse{}, false
		}
		name[i] = v
	}
	version, err := strconv.Atoi(name[1])
	addr, aerr := netip.ParseAddr(name[3])
	var rec keyUseRec
	if err != nil || aerr != nil || json.Unmarshal(kv.Value, &rec) != nil {
		return store.KeyUse{}, false
	}
	if rec.First.IsZero() || rec.First.After(rec.At) {
		rec.First = rec.At
	}
	return store.KeyUse{KeyRef: name[0], Version: version, Device: name[2], Addr: addr, Server: name[4], At: rec.At, First: rec.First}, true
}

func (s *Store) keyReporterOf(kv *mvccpb.KeyValue) (store.KeyReporter, bool) {
	name, err := url.PathUnescape(strings.TrimPrefix(string(kv.Key), s.k.keyReporters()))
	var rec keyReporterRec
	if err != nil || name == "" || json.Unmarshal(kv.Value, &rec) != nil {
		return store.KeyReporter{}, false
	}
	return store.KeyReporter{Server: name, At: rec.At, Started: rec.Started, Stopped: rec.Stopped, Doubled: rec.Doubled}, true
}

// KeyUses reads the reporters and the uses at one revision. A record that does
// not parse is skipped and said by family, never by content; its device then
// reads as not seen.
func (s *Store) KeyUses(ctx context.Context) ([]store.KeyUse, []store.KeyReporter, error) {
	us, rs, _, _, err := s.readKeyUses(ctx)
	return us, rs, err
}

// readKeyUses is KeyUses with each record's key and revision, for the prune.
func (s *Store) readKeyUses(ctx context.Context) (us []store.KeyUse, rs []store.KeyReporter,
	useKeys, repKeys []keyAt, err error) {
	var rev int64
	skipped := map[string]int{}
	err = s.scanKeyUse(ctx, s.k.keyReporters(), &rev, func(kv *mvccpb.KeyValue) {
		r, ok := s.keyReporterOf(kv)
		if !ok {
			skipped[famKeyUse+"s/"]++
			return
		}
		rs = append(rs, r)
		repKeys = append(repKeys, keyAt{string(kv.Key), kv.ModRevision})
	})
	if err == nil {
		err = s.scanKeyUse(ctx, s.k.keyUseDevices(), &rev, func(kv *mvccpb.KeyValue) {
			u, ok := s.keyUseOf(kv)
			if !ok {
				skipped[famKeyUse+"d/"]++
				return
			}
			us = append(us, u)
			useKeys = append(useKeys, keyAt{string(kv.Key), kv.ModRevision})
		})
	}
	if err != nil {
		return nil, nil, nil, nil, err
	}
	for fam, n := range skipped {
		s.logf("etcd: %d records under %s do not parse; the key-use read skipped them", n, fam)
	}
	return us, rs, useKeys, repKeys, nil
}

// keyAt is a record's key and the revision it was read at.
type keyAt struct {
	key string
	mod int64
}

// PruneKeyUses deletes the uses older than uses and the reporters older than
// reporters. A delete is conditional on the revision that was read, so a use
// written meanwhile stays.
func (s *Store) PruneKeyUses(ctx context.Context, uses, reporters time.Time) (int, error) {
	us, rs, useKeys, repKeys, err := s.readKeyUses(ctx)
	if err != nil {
		return 0, err
	}
	if afterKeyUseRead != nil {
		afterKeyUseRead()
	}
	var ops []clientv3.Op
	for i, u := range us {
		if u.At.Before(uses) {
			ops = append(ops, deleteIfUnchanged(useKeys[i]))
		}
	}
	for i, r := range rs {
		if r.At.Before(reporters) {
			ops = append(ops, deleteIfUnchanged(repKeys[i]))
		}
	}
	n := 0
	err = chunked(probing(ctx), s.tok, ops, func(resp *clientv3.TxnResponse) {
		for _, r := range resp.Responses {
			if t := r.GetResponseTxn(); t != nil && t.Succeeded {
				n++
			}
		}
	})
	return n, err
}

func deleteIfUnchanged(k keyAt) clientv3.Op {
	return clientv3.OpTxn([]clientv3.Cmp{unchanged(k.key, k.mod)}, []clientv3.Op{clientv3.OpDelete(k.key)}, nil)
}
