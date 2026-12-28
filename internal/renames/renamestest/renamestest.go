// Package renamestest puts entries in the table of renamed names for one test. It is never linked into a program: tests/ci fails
// if one imports it.
package renamestest

import (
	"testing"

	"github.com/blanketfish/port49/internal/renames"
)

// Install makes entries the table until the test ends.
func Install(t testing.TB, entries ...renames.Entry) {
	t.Helper()
	t.Cleanup(renames.SetEntriesForTest(entries))
}
