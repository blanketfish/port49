package main

import (
	"os"
	"testing"
)

// The tests that run the service in-process would make the whole test binary
// non-dumpable, so a failing test could leave no core for debugging. The
// real-process test's child keeps the real hook (PORT49_TEST_REAL_HARDEN).
func TestMain(m *testing.M) {
	if os.Getenv("PORT49_TEST_REAL_HARDEN") == "" {
		hardenProcess = func() error { return nil }
	}
	os.Exit(m.Run())
}
