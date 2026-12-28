package port49d

import "github.com/blanketfish/port49/internal/platform/platformtest"

// The tests that move a policy between platform sets need a second set, which no program has.
func init() { platformtest.Install() }
