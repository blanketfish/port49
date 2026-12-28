package platform

import "fmt"

// AddTestSet adds a platform set for tests alone. internal/platform/platformtest is its only caller, and tests/ci
// fails if another file calls it or a program links that package. Call it from an init, before anything reads a set.
// It panics if the version exists or is not lower than every set port49 has.
func AddTestSet(version string, set map[string]Dialect, generic Dialect) {
	if _, ok := parseVersion(version); !ok {
		panic(fmt.Sprintf("platform: test set %q is not a version", version))
	}
	if _, ok := sets[version]; ok {
		panic("platform: the test set " + version + " exists already")
	}
	for have := range sets {
		if !NewerSet(version, have) {
			panic(fmt.Sprintf("platform: the test set %s is not lower than set %s", version, have))
		}
	}
	copied := make(map[string]Dialect, len(set))
	for name, d := range set {
		copied[name] = d.clone()
	}
	sets[version] = copied
	setChanges[version] = "For tests."
	generics[version] = generic.clone()
}
