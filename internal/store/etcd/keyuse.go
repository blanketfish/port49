package etcd

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/store"
)

// Which key version each device used (store.KeyUses). Two kinds of record,
// both JSON, in the clear, with no lease: the broker deletes old ones
// (PruneKeyUses), because records that live for 90 days and are written
// again every ten minutes would leave a lease for each.
//
//	ku/d/<key_ref>/<version>/<device>/<server>   {"at": ..., "addr": ...}
//	ku/s/<server>                                {"at": ..., "started": ...}
//
// Every call is made with probing(ctx): a refusal of a report is expected
// where an older role lacks the grant (daemonReports), and is told to no one,
// so it never starts the probes that can close port49d's listeners.

var _ store.KeyUses = (*Store)(nil)

const keyUsePage = 1000

type keyUseRec struct {
	At   time.Time  `json:"at"`
	Addr netip.Addr `json:"addr"`
}

type keyReporterRec struct {
	At      time.Time `json:"at"`
	Started time.Time `json:"started"`
}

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

func (s *Store) PutKeyUses(ctx context.Context, us []store.KeyUse) error {
	ops := make([]clientv3.Op, 0, len(us))
	for _, u := range us {
		body, err := json.Marshal(keyUseRec{At: u.At, Addr: u.Addr})
		if err != nil {
			return err
		}
		ops = append(ops, clientv3.OpPut(s.k.keyUse(u), string(body)))
	}
	return chunked(probing(ctx), s.tok, ops, nil)
}

func (s *Store) PutKeyReporter(ctx context.Context, r store.KeyReporter) error {
	body, err := json.Marshal(keyReporterRec{At: r.At, Started: r.Started})
	if err != nil {
		return err
	}
	_, err = s.tok.Put(probing(ctx), s.k.keyReporter(r.Server), string(body))
	return unavailable(err)
}

func (s *Store) DropKeyReporter(ctx context.Context, server string) error {
	_, err := s.tok.Delete(probing(ctx), s.k.keyReporter(server))
	return unavailable(err)
}

func (s *Store) DropKeyVersion(ctx context.Context, keyRef string, version int) error {
	_, err := s.tok.Delete(probing(ctx), s.k.keyUseVersion(keyRef, version), clientv3.WithPrefix())
	return unavailable(err)
}

func (s *Store) DropKeyUses(ctx context.Context) error {
	_, err := s.tok.Delete(probing(ctx), s.k.keyUseDevices(), clientv3.WithPrefix())
	return unavailable(err)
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
			return unavailable(err)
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
	if len(parts) != 4 {
		return store.KeyUse{}, false
	}
	var name [4]string
	for i, p := range parts {
		v, err := url.PathUnescape(p)
		if err != nil {
			return store.KeyUse{}, false
		}
		name[i] = v
	}
	version, err := strconv.Atoi(name[1])
	var rec keyUseRec
	if err != nil || json.Unmarshal(kv.Value, &rec) != nil {
		return store.KeyUse{}, false
	}
	return store.KeyUse{KeyRef: name[0], Version: version, Device: name[2], Server: name[3], Addr: rec.Addr, At: rec.At}, true
}

func (s *Store) keyReporterOf(kv *mvccpb.KeyValue) (store.KeyReporter, bool) {
	name, err := url.PathUnescape(strings.TrimPrefix(string(kv.Key), s.k.keyReporters()))
	var rec keyReporterRec
	if err != nil || name == "" || json.Unmarshal(kv.Value, &rec) != nil {
		return store.KeyReporter{}, false
	}
	return store.KeyReporter{Server: name, At: rec.At, Started: rec.Started}, true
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
