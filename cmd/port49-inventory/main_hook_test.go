package main

import (
	"os"
	"testing"
)

// The tests that run the service in-process would make the whole test binary
// non-dumpable, so a failing test could leave no core for debugging. The
// service a real start runs hardens for real; TestCoreDumps... swaps its own
// hook in.
func TestMain(m *testing.M) {
	hardenProcess = func() error { return nil }
	os.Exit(m.Run())
}
