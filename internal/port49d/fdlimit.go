package port49d

import (
	"fmt"
	"strings"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/connlimit"
	"github.com/blanketfish/port49/internal/daemon/server"
)

// What the open-file limit is shared between. The cap and the pool for
// sources the inventory does not admit (server.StrangerSlots) are the TACACS+
// connections; beside them the broker's API and the metrics port hold
// connections of their own, and the spool, the store and the logs need
// descriptors. budgetFor divides the limit so that a flood on any of them
// leaves the others theirs. Never less than 256 go to the broker's API (what
// v0.1.0 gave it), 64 to the metrics port, and 192 stay for the rest.
const (
	// v010Spare is what v0.1.0 asked an explicit limits.max_connections to
	// leave: a value that left it is kept, as it was.
	v010Spare = 256
	// restFDs stay for the spool, the store and the logs when the shares are cut.
	restFDs = 192
	// otherFDs are what the default cap leaves for them when the limit is large.
	otherFDs = 1024
	maxCap   = 1 << 20
)

// fdBudget is how the open-file limit is divided.
type fdBudget struct {
	Cap     int // TACACS+ connections from devices in the inventory
	Pool    int // TACACS+ connections from other addresses
	Broker  int // the broker's API
	Metrics int // the metrics port
	// Lowered says, when an explicit cap was taken down, the number used and what to change.
	Lowered string
	// Shares says, when the pool or a listener got less than its full size, what each got.
	Shares string
}

// brokerConnsFor is the broker API's share of nofile descriptors: a quarter,
// between 256 and broker.MaxConns.
func brokerConnsFor(nofile uint64) int {
	return int(min(max(nofile/4, 256), broker.MaxConns))
}

// metricsConnsFor is the metrics port's share: a sixteenth, between 64 and 256.
func metricsConnsFor(nofile uint64) int {
	return int(min(max(nofile/16, 64), uint64(connlimit.Metrics.Total)))
}

// budgetFor resolves limits.max_connections (decision 53 ruling 8) against the
// open-file limit. A value that leaves 256 is kept, as v0.1.0 kept it, and the
// pool and the listeners take what is left. A larger value, which v0.1.0
// refused, is taken down and explained in Lowered: nothing here stops a start.
// Unset, the cap is what the limit holds less the rest, the listeners and the
// pool.
func budgetFor(set int, nofile uint64) fdBudget {
	if nofile == 0 {
		nofile = 4096 // unreadable: a cap a stock host sustains
	}
	var b fdBudget
	if set != 0 && uint64(set)+v010Spare <= nofile {
		b.Cap = set
		// The pool takes what is left after v0.1.0's spare 256, the metrics
		// port's 64 and the 192 for the rest (the broker's API shares the 256),
		// and at least 8.
		b.Pool = min(server.StrangerSlots(set), max(int(nofile)-set-v010Spare-64-restFDs, min(32, int(nofile)-set-v010Spare), 8))
	} else {
		usable := nofile / 2
		if bn, mn := uint64(brokerConnsFor(nofile)), uint64(metricsConnsFor(nofile)); nofile > 2*(otherFDs+bn+mn) {
			usable = nofile - otherFDs - bn - mn
		}
		b.Cap = min(max(shareOf(usable), 1), maxCap)
		if set != 0 {
			b.Cap = min(b.Cap, set)
			b.Lowered = fmt.Sprintf("limits.max_connections %d needs an open-file limit of %d and this one is %d: port49d "+
				"uses %d. Raise LimitNOFILE= in the unit, or lower limits.max_connections to %d or less to keep it",
				set, set+v010Spare, nofile, b.Cap, max(int(nofile)-v010Spare, 1))
		}
		b.Pool = server.StrangerSlots(b.Cap)
	}
	// What the cap and its pool leave is shared by the two listeners, as far as it goes.
	avail := int(nofile) - b.Cap - b.Pool - restFDs
	b.Broker = min(max(min(int(nofile/4), avail*4/5), 256), broker.MaxConns)
	b.Metrics = min(max(min(int(nofile/16), avail/5), 64), connlimit.Metrics.Total)
	if b.Pool < server.StrangerSlots(b.Cap) || b.Broker < broker.MaxConns || b.Metrics < connlimit.Metrics.Total {
		b.Shares = fmt.Sprintf("the open-file limit %d leaves room for %d TACACS+ connections from devices in the inventory, "+
			"%d from other addresses, %d for the broker's API and %d for the metrics port, less than their full size; "+
			"raise LimitNOFILE= to give them all of it", nofile, b.Cap, b.Pool, b.Broker, b.Metrics)
	}
	return b
}

// shareOf is the cap that, with its pool (a sixteenth, at least 32), takes
// usable descriptors.
func shareOf(usable uint64) int {
	n := int64(usable) - 32
	if n/16 > 32 {
		n = int64(usable * 16 / 17)
	}
	return int(max(n, 0))
}

// openFileLimit is RLIMIT_NOFILE's soft limit, which the Go runtime raises to
// the hard limit at start; 0 when it cannot be read.
func openFileLimit() uint64 { return connlimit.OpenFiles() }

// capSource is where the start line says the cap came from. An open-file
// limit that could not be read is said so, with the default the cap was
// sized from, never as a limit of 0.
func capSource(set int, limit uint64) string {
	switch {
	case set != 0:
		return "limits.max_connections"
	case limit == 0:
		return "the open-file limit could not be read, so 4096 is taken, less what the spool, the store, the logs, the metrics port, the broker's API and the pool for other addresses keep"
	}
	return fmt.Sprintf("the open-file limit %d, less what the spool, the store, the logs, the metrics port, the broker's API and the pool for other addresses keep", limit)
}

// shippedNoFile is LimitNOFILE= in the shipped unit.
const shippedNoFile = 65536

// capWarning is the warning check-config gives for a limits.max_connections
// that would be taken down under the shipped unit's open-file limit. The check
// cannot read the service's own limit, so a larger one, in a container or a
// unit of its own, makes the warning moot.
func capWarning(cfg config.Config) string {
	if cfg.Role != config.RoleDaemon || cfg.Limits.MaxConnections == 0 {
		return ""
	}
	lowered := budgetFor(cfg.Limits.MaxConnections, shippedNoFile).Lowered
	if lowered == "" {
		return ""
	}
	return strings.Replace(lowered, " and this one is ", " and the shipped unit gives ", 1) +
		"; a start goes on with that number, and with a larger open-file limit this warning does not apply"
}
