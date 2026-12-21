package port49d

import "github.com/blanketfish/port49/internal/harden"

// hardenProcess is harden.Process, a var for the tests that call Main or
// BrokerMain in the test binary.
var hardenProcess = harden.Process

// noCoreDumps turns core dumps off for proc, before it reads any secret.
func noCoreDumps(proc string) { harden.NoCoreDumps(stderr, proc, hardenProcess) }
