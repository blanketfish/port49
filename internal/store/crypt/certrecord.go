package crypt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/store"
)

// sealedCerts is store.CertRecords over a backend that holds the sealed bytes
// alone. A record is sealed to its key, so one moved to another key, written
// in the clear, or sealed under a key that is gone is not used: it reads as a
// record that did not open, counted and told as any other.
type sealedCerts struct {
	inner store.CertRecords
	w     *wrapped // for its open-failure accounting only
}

// SealCertRecords is inner with each certificate's leaf and issuer sealed.
func SealCertRecords(inner store.CertRecords, k Keys, openFailures *prometheus.CounterVec, opts ...Option) store.CertRecords {
	w := &wrapped{keys: k, openFailures: openFailures, ledger: NewLedger()}
	for _, o := range opts {
		o(w)
	}
	return &sealedCerts{inner: inner, w: w}
}

type certBody struct {
	Leaf   []byte `json:"leaf"`
	Issuer []byte `json:"issuer"`
}

var errCertBody = errors.New("crypt: a certificate record's sealed part does not decode")

func certRecordAAD(key string) []byte {
	return []byte(fmt.Sprintf("|cert_record|%d:%s", len(key), key))
}

func (c *sealedCerts) seal(r store.CertRecord) (store.CertRecord, error) {
	b, err := json.Marshal(certBody{Leaf: r.Leaf, Issuer: r.Issuer})
	if err != nil {
		return r, err
	}
	sealed, err := c.w.keys.SealBound(b, certRecordAAD(r.Key))
	if err != nil {
		return r, err
	}
	return store.CertRecord{Key: r.Key, Sealed: sealed, WrittenAt: r.WrittenAt, Version: r.Version}, nil
}

func (c *sealedCerts) PutCertRecord(ctx context.Context, r store.CertRecord) error {
	s, err := c.seal(r)
	if err != nil {
		return err
	}
	return c.inner.PutCertRecord(ctx, s)
}

func (c *sealedCerts) SwapCertRecord(ctx context.Context, r store.CertRecord) error {
	s, err := c.seal(r)
	if err != nil {
		return err
	}
	return c.inner.SwapCertRecord(ctx, s)
}

func (c *sealedCerts) DeleteCertRecord(ctx context.Context, key string, version int64) error {
	return c.inner.DeleteCertRecord(ctx, key, version)
}

func (c *sealedCerts) ListCertRecords(ctx context.Context) ([]store.CertRecord, error) {
	recs, err := c.inner.ListCertRecords(ctx)
	if err != nil {
		return nil, err
	}
	for i, r := range recs {
		b, err := c.w.keys.OpenBound(r.Sealed, certRecordAAD(r.Key))
		var body certBody
		if err == nil && (json.Unmarshal(b, &body) != nil || len(body.Leaf) == 0 || len(body.Issuer) == 0) {
			err = errCertBody
		}
		if err != nil {
			recs[i].Unopened = c.w.openErr("certificate record", r.Sealed, err)
			continue
		}
		recs[i].Leaf, recs[i].Issuer = body.Leaf, body.Issuer
		recs[i].Stale = c.w.keys.Previous != nil && store.SealedKeyID(r.Sealed) == c.w.keys.Previous.ID
	}
	return recs, nil
}

// ScanOpened calls fn for each live context in feed that opens under keys,
// with its credential. One that does not open is passed over.
func ScanOpened(ctx context.Context, feed store.ContextFeed, keys Keys, fn func(store.ContextKey, store.Context)) error {
	_, err := feed.ScanContexts(ctx, func(k store.ContextKey, c store.Context) {
		if oc, _, err := openContextWith(keys, k, c); err == nil {
			fn(k, oc)
		}
	})
	return err
}
