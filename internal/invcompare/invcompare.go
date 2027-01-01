// Package invcompare is what `port49 inventory diff`, `port49 inventory export` and
// `port49d inventory compare` share: asking the inventory service for its list, and judging a
// new list against the one in force as port49d's reload does.
package invcompare

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/policy"
)

// Check is what port49d's reload of the inventory alone refuses: too many devices taken out of
// service (bundle.Check), and more changed keys, transports or addresses that stop logins than the limit allows,
// unless inventory.approve_changes names exactly this change. A device that loses an address, or gets another first one, and keeps
// an address, goes on working: Notes says it. nil means port49d would take new.
func Check(old, new *policy.Policy, l config.InventoryLimits, now time.Time) error {
	if err := bundle.Check(old, new, l.MaxRemovedPercent, now); err != nil {
		return err
	}
	changes, _ := bundle.Stopping(bundle.ConnectionChanges(old, new, now))
	id := bundle.ChangeID(changes)
	if len(changes) <= l.MaxConnectionChanges || id == l.ApproveChanges {
		return nil
	}
	return fmt.Errorf("%s; those devices can't log in until each one is changed too; if that is planned, set "+
		"inventory.approve_changes: %s in port49d.yaml and send SIGHUP, and port49d takes exactly this change",
		bundle.TooManyConnectionChanges(changes, l.MaxConnectionChanges), id)
}

// Notes is the line for the devices of new that lose an address, or get another first one, and keep an address: their logins go on, and
// the person who edited the file checks them. "" if there are none.
func Notes(old, new *policy.Policy, now time.Time) string {
	_, others := bundle.Stopping(bundle.ConnectionChanges(old, new, now))
	if len(others) == 0 {
		return ""
	}
	names := make([]string, 0, 3)
	for _, c := range others[:min(len(others), 3)] {
		names = append(names, c.Device)
	}
	more := ""
	if len(others) > len(names) {
		more = fmt.Sprintf(" and %d more", len(others)-len(names))
	}
	return fmt.Sprintf("check: %s with a lost address or another first one: %s%s. Each keeps an address, so its logins go on; "+
		"`port49 ssh` connects to the first one", bundle.DeviceCount(len(others)), strings.Join(names, ", "), more)
}

// Service is the part of the inventory client that Fetch asks.
type Service interface {
	Bundle(ctx context.Context, etag string) (raw []byte, newETag string, notModified bool, err error)
	BundleAt(ctx context.Context, seq int64) ([]byte, error)
}

// FetchError is the service not answering with a bundle.
type FetchError struct{ Err error }

func (e *FetchError) Error() string { return e.Err.Error() }
func (e *FetchError) Unwrap() error { return e.Err }

// OpenError is a bundle that does not open under the verify keys.
type OpenError struct{ Err error }

func (e *OpenError) Error() string { return e.Err.Error() }
func (e *OpenError) Unwrap() error { return e.Err }

// SequenceError is a genuine bundle that is not the one asked for.
type SequenceError struct{ Got, Want int64 }

func (e *SequenceError) Error() string {
	return fmt.Sprintf("the service answered bundle %d for bundle %d", e.Got, e.Want)
}

// Fetched is a bundle the service sent, as it sent it and as it opens.
type Fetched struct {
	Raw []byte
	Doc bundle.Document
	Inv admission.Inventory
}

// Fetch is the bundle the service publishes, or bundle from from its history when from is 1 or
// more, opened against keys as port49d opens it: nothing in it is used before the signature
// verifies.
func Fetch(ctx context.Context, c Service, keys []ed25519.PublicKey, from int64) (Fetched, error) {
	var raw []byte
	var err error
	if from > 0 {
		raw, err = c.BundleAt(ctx, from)
	} else {
		raw, _, _, err = c.Bundle(ctx, "")
	}
	if err != nil {
		return Fetched{}, &FetchError{err}
	}
	doc, inv, err := bundle.Open(raw, keys)
	if err != nil {
		return Fetched{}, &OpenError{err}
	}
	if from > 0 && doc.Sequence != from {
		return Fetched{}, &SequenceError{Got: doc.Sequence, Want: from}
	}
	return Fetched{Raw: raw, Doc: doc, Inv: inv}, nil
}
