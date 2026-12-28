// Package platformtest holds the platform set that tests use to move between sets. It is never linked into a
// program: tests/ci fails if one imports it.
package platformtest

import (
	"slices"
	"sync"

	"github.com/blanketfish/port49/internal/platform"
)

// Version is the test-only set. It is lower than every set port49 ships.
const Version = "0.9.0"

var once sync.Once

// Install registers the set. Call it once, from an init in a _test.go file.
func Install() {
	once.Do(func() {
		generic, _ := platform.Generic(platform.DefaultSet)
		platform.AddTestSet(Version, Older(), generic)
	})
}

// Older is the set: the newest one, with juniper_junos not sent its rules, and without the config checks of
// arista_eos and cisco_iosxe that have unless_present.
func Older() map[string]platform.Dialect {
	set, _ := platform.Set(platform.DefaultSet)
	if d, ok := set["juniper_junos"]; ok {
		d.CommandProjection = ""
		d.Bits = nil
		d.CarveOuts = nil
		d.BitDelivery = ""
		d.LocalUserNames = nil
		d.CeilingBits = nil
		d.CeilingLevels = nil
		d.RPCEntryDenies = nil
		d.DenyReachBits = nil
		d.DeviceConfig = nil
		d.Verified = ""
		d.ConfigChecks = slices.DeleteFunc(d.ConfigChecks, func(c platform.ConfigCheck) bool {
			return c.Match == `^set\s+system\s+login\s+class\s+p49-remote\s+permissions\b`
		})
		set["juniper_junos"] = d
	}
	for _, name := range []string{"arista_eos", "cisco_iosxe"} {
		if d, ok := set[name]; ok {
			d.ConfigChecks = slices.DeleteFunc(d.ConfigChecks, func(c platform.ConfigCheck) bool { return c.UnlessPresent != "" })
			set[name] = d
		}
	}
	return set
}
