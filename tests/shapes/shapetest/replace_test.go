package shapetest_test

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

func TestReplaceRefusesATextThatIsNotThere(t *testing.T) {
	if got, err := shapetest.Replace("a b a", "a", "x", "b", "y"); err != nil || got != "x y x" {
		t.Errorf("Replace = %q, %v", got, err)
	}
	if got, err := shapetest.Replace("a b", "a", "x", "gone", "y"); err == nil || got != "" || !strings.Contains(err.Error(), `"gone"`) {
		t.Errorf("a text that isn't there: %q, %v; want an error that names it", got, err)
	}
	if _, err := shapetest.Replace("a", "a"); err == nil {
		t.Error("an old text with no new one was taken")
	}
}
