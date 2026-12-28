package platformtest_test

import (
	"slices"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/platform/platformtest"
)

func init() { platformtest.Install() }

// The test set is the shipped one with Junos not sent its rules.
func TestOlderLeavesJunosUnprojected(t *testing.T) {
	shipped, _ := platform.Set(platform.DefaultSet)
	if !shipped["juniper_junos"].Projected() {
		t.Fatal("the shipped juniper_junos is not projected")
	}
	if platformtest.Older()["juniper_junos"].Projected() {
		t.Fatal("the test set's juniper_junos is projected")
	}
}

func TestOlderIsValid(t *testing.T) {
	for name, d := range platformtest.Older() {
		if err := platform.Validate(name, d); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTheTestSetIsLowerThanEverySet(t *testing.T) {
	sets := platform.Sets()
	if !slices.Contains(sets, platformtest.Version) {
		t.Fatalf("Sets() = %v, want it to hold %s", sets, platformtest.Version)
	}
	if sets[0] != platformtest.Version {
		t.Fatalf("Sets() = %v, want %s first", sets, platformtest.Version)
	}
	if platform.NewerSet(platformtest.Version, platform.DefaultSet) != true {
		t.Fatalf("%s is not older than %s", platformtest.Version, platform.DefaultSet)
	}
}

// With the test set installed, every set still has its line, and the test set's says so.
func TestTheTestSetSaysItIsForTests(t *testing.T) {
	for _, v := range platform.Sets() {
		if platform.SetChange(v) == "" {
			t.Errorf("set %s has no line", v)
		}
	}
	if platform.SetChange(platformtest.Version) != "For tests." {
		t.Errorf("the test set's line is %q", platform.SetChange(platformtest.Version))
	}
}
