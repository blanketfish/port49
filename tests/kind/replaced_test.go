package kind

import (
	"testing"

	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// replaced is body with each old text made the new one, as shapetest.Replace does, and fails the test when a shipped file or page no longer has an old text.
func replaced(t *testing.T, body string, oldnew ...string) string {
	t.Helper()
	out, err := shapetest.Replace(body, oldnew...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
