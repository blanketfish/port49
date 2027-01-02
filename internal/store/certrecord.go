package store

import (
	"context"
	"time"
)

// CertRecord is what the broker keeps of a certificate that something of a
// session may still rely on: its leaf and its direct issuer, so the region's
// runner can ask the CA's OCSP responder about it again with nobody at the
// door (decision 33, amended 2027-01). A backend holds Sealed alone; the
// sealing layer fills Leaf and Issuer when it opens a record, and Sealed when
// it writes one.
type CertRecord struct {
	Key          string // CertKey(issuer, serial)
	Sealed       []byte
	WrittenAt    time.Time
	Leaf, Issuer []byte // DER
	// Version is the backend's revision of the record as read: a swap or a
	// delete made with it holds only while the record is unchanged.
	Version int64
	// Stale is a record that opened under the previous encryption key. Unopened
	// is why a record did not open; the record is then no certificate.
	Stale    bool
	Unopened error
}

// CertRecords is the certificates in use, one record each, in the session
// store. It is no part of Store: a login never reads it, and the broker's
// role alone may reach it.
type CertRecords interface {
	// PutCertRecord writes r.Sealed and r.WrittenAt under r.Key, replacing any.
	PutCertRecord(ctx context.Context, r CertRecord) error
	// ListCertRecords reads every record at one revision.
	ListCertRecords(ctx context.Context) ([]CertRecord, error)
	// SwapCertRecord writes r.Sealed, keeping r.WrittenAt, only if the record
	// is still at r.Version; else ErrConflict.
	SwapCertRecord(ctx context.Context, r CertRecord) error
	// DeleteCertRecord deletes the record only if it is still at version; else
	// ErrConflict. A record already gone is no error.
	DeleteCertRecord(ctx context.Context, key string, version int64) error
}
