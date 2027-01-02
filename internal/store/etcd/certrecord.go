package etcd

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/store"
)

// The certificates in use (store.CertRecords): cc/<cert key>, JSON, no
// lease. The sealed part holds the leaf and its issuer; the clear part is the
// time of the last write, which the runner's delete reads.
var _ store.CertRecords = (*Store)(nil)

type certRec struct {
	WrittenAt time.Time `json:"written_at"`
	Sealed    []byte    `json:"sealed"`
}

func (s *Store) PutCertRecord(ctx context.Context, r store.CertRecord) error {
	if r.Key == "" {
		return store.ErrNoKey
	}
	body, err := json.Marshal(certRec{WrittenAt: r.WrittenAt, Sealed: r.Sealed})
	if err != nil {
		return err
	}
	_, err = s.tok.Put(ctx, s.k.certRecord(r.Key), string(body))
	return unavailable(err)
}

func (s *Store) ListCertRecords(ctx context.Context) ([]store.CertRecord, error) {
	prefix := s.k.family(famCertRecord)
	end := clientv3.GetPrefixRangeEnd(prefix)
	var out []store.CertRecord
	var rev int64
	from := prefix
	for {
		opts := []clientv3.OpOption{clientv3.WithRange(end), clientv3.WithLimit(certRecordPage)}
		if rev != 0 {
			opts = append(opts, clientv3.WithRev(rev))
		}
		resp, err := s.tok.Get(ctx, from, opts...)
		if err != nil {
			return nil, unavailable(err)
		}
		if rev == 0 {
			rev = resp.Header.Revision
		}
		for _, kv := range resp.Kvs {
			if r, ok := s.certRecordOf(kv); ok {
				out = append(out, r)
			}
		}
		if !resp.More || len(resp.Kvs) == 0 {
			return out, nil
		}
		from = string(resp.Kvs[len(resp.Kvs)-1].Key) + "\x00"
	}
}

const certRecordPage = 500

// certRecordOf is one record. A body that does not parse still names its key
// and version, with nothing sealed, so it is seen, and deleted once nothing
// holds it.
func (s *Store) certRecordOf(kv *mvccpb.KeyValue) (store.CertRecord, bool) {
	name := strings.TrimPrefix(string(kv.Key), s.k.family(famCertRecord))
	key, err := url.PathUnescape(name)
	if err != nil || key == "" || esc(key) != name {
		return store.CertRecord{}, false // a key this code did not write: it could not be deleted either
	}
	var rec certRec
	_ = json.Unmarshal(kv.Value, &rec)
	return store.CertRecord{Key: key, Sealed: rec.Sealed, WrittenAt: rec.WrittenAt, Version: kv.ModRevision}, true
}

func (s *Store) SwapCertRecord(ctx context.Context, r store.CertRecord) error {
	body, err := json.Marshal(certRec{WrittenAt: r.WrittenAt, Sealed: r.Sealed})
	if err != nil {
		return err
	}
	k := s.k.certRecord(r.Key)
	resp, err := s.tok.Txn(ctx).If(unchanged(k, r.Version)).Then(clientv3.OpPut(k, string(body))).Commit()
	if err != nil {
		return unavailable(err)
	}
	if !resp.Succeeded {
		return store.ErrConflict
	}
	return nil
}

func (s *Store) DeleteCertRecord(ctx context.Context, key string, version int64) error {
	k := s.k.certRecord(key)
	resp, err := s.tok.Txn(ctx).If(unchanged(k, version)).Then(clientv3.OpDelete(k)).Commit()
	if err != nil {
		return unavailable(err)
	}
	if !resp.Succeeded {
		// Gone already (version compared against nothing is 0) is not a conflict.
		if g, err := s.tok.Get(ctx, k, clientv3.WithCountOnly()); err == nil && g.Count == 0 {
			return nil
		}
		return store.ErrConflict
	}
	return nil
}
