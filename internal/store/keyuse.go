package store

import (
	"context"
	"net/netip"
	"time"
)

// KeyUse is one port49d's record that a device sent packets that a TACACS+
// key version opened, from one address. At is the last of them and First the
// first: a store keeps the earlier First of two writes. It holds no key and
// no secret_ref.
type KeyUse struct {
	Device, KeyRef string
	Version        int
	Server         string     // the port49d's host name
	Addr           netip.Addr // the device's address
	At, First      time.Time
}

// KeyReporter is a port49d's own record: what it saw before At is stored.
// Stopped says it stopped cleanly at At and saved everything first.
type KeyReporter struct {
	Server      string
	At, Started time.Time
	Stopped     bool
}

// KeyUses is which key version each device used, as each port49d reports it.
// It is no part of Store: nothing that answers a login calls it.
type KeyUses interface {
	// PutKeyUses stores each use, replacing that server's earlier use of the
	// same device, key, version and address, and keeping the earlier First of
	// the two. A zero First is At.
	PutKeyUses(ctx context.Context, us []KeyUse) error
	PutKeyReporter(ctx context.Context, r KeyReporter) error
	// DropKeyVersion deletes every use of one version of one key.
	DropKeyVersion(ctx context.Context, keyRef string, version int) error
	// DropKeyUses deletes every use and no reporter: after a restore.
	DropKeyUses(ctx context.Context) error
	// KeyUses reads the uses and the reporters at one revision.
	KeyUses(ctx context.Context) ([]KeyUse, []KeyReporter, error)
	// PruneKeyUses deletes the uses older than uses and the reporters older
	// than reporters, and says how many it deleted. A record exactly at its
	// limit stays.
	PruneKeyUses(ctx context.Context, uses, reporters time.Time) (int, error)
}
