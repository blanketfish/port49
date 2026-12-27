package platformtest_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/platform/platformtest"
)

func init() { platformtest.Install() }

// The test set stands for the first set: the same Junos adapter.
func TestOlderIsTheFirstSetsJunos(t *testing.T) {
	first, ok := platform.Set("1.0.0")
	if !ok {
		t.Fatal("no set 1.0.0")
	}
	got := platformtest.Older()["juniper_junos"]
	if !reflect.DeepEqual(got, first["juniper_junos"]) {
		t.Fatalf("the test set's juniper_junos is not set 1.0.0's:\n got %#v\nwant %#v", got, first["juniper_junos"])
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
