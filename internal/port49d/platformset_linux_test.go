package port49d

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/platform"
)

var pinLine = regexp.MustCompile(`(?m)^platform_set: .*\n`)

// pinned is s with its platform_set line set to set, added where s has none, or left out when set is "".
func pinned(s, set string) string {
	s = pinLine.ReplaceAllLiteralString(s, "")
	if set == "" {
		return s
	}
	return "platform_set: " + set + "\n" + s
}

// A policy file with no platform_set is refused at a start, and check-config says the same, in the same words: port49d
// does not start on it, and the line says what to write. This is what a port49d upgraded from a build that took such a
// file meets at its first restart.
func TestAStartAndCheckConfigRefuseAPolicyWithNoPlatformSet(t *testing.T) {
	d := newDriftTree(t)
	d.setInventory(t, "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1]}\n"+
		"  - {name: srx1, platform: juniper_junos, addresses: [127.0.0.2]}\n"+
		"key_groups:\n  - {match: {cidr: 127.0.0.0/8}, key_ref: k}\n")
	d.setPolicy(t, func(s string) string { return pinned(s, "") })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := run(ctx, d.cfgPath)
	if start == nil || !strings.Contains(start.Error(), "platform_set is missing") ||
		!strings.Contains(start.Error(), "platform_set: "+platform.DefaultSet) ||
		!strings.Contains(start.Error(), "The policy covers 1 juniper_junos device. If people already log in to it through port49, "+
			"load the login classes on the devices first") || strings.Contains(start.Error(), "\n") {
		t.Fatalf("the start: %v", start)
	}
	var check bytes.Buffer
	if n := checkConfig(d.cfgPath, config.RoleDaemon, &check); n != 1 || !strings.Contains(check.String(), start.Error()) ||
		!strings.Contains(check.String(), "a start would fail") {
		t.Errorf("%d refusals, want the start's one, %v:\n%s", n, start, check.String())
	}
	d.setPolicy(t, func(s string) string { return pinned(s, platform.DefaultSet) })
	if start, check := warned(t, d); strings.Contains(start+check, "platform_set") {
		t.Errorf("said of a policy that names one:\n%s\n%s", start, check)
	}
}

// A policy that names a set port49 does not have is refused at a start and by check-config in one line, with the
// sets port49 has, and from a newer port49 it says to upgrade the program.
func TestAStartAndCheckConfigRefuseASetPort49DoesNotHave(t *testing.T) {
	d := newDriftTree(t)
	d.setInventory(t, "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1]}\n"+
		"  - {name: srx1, platform: juniper_junos, addresses: [127.0.0.2]}\n"+
		"key_groups:\n  - {match: {cidr: 127.0.0.0/8}, key_ref: k}\n")
	for _, c := range []struct{ set, want, classes string }{
		{"0.1.0", "platform_set: this port49 has no platform set 0.1.0. It has ", "load the login classes on the devices first"},
		{"9.0.0", "Set 9.0.0 is from a newer port49, so upgrade this program first", ""},
	} {
		d.setPolicy(t, func(s string) string { return pinned(s, c.set) })
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		start := run(ctx, d.cfgPath)
		cancel()
		if start == nil || !strings.Contains(start.Error(), c.want) || strings.Contains(start.Error(), "\n") ||
			strings.Contains(start.Error(), "login classes") != (c.classes != "") {
			t.Fatalf("%s, the start: %v", c.set, start)
		}
		var check bytes.Buffer
		if n := checkConfig(d.cfgPath, config.RoleDaemon, &check); n != 1 || !strings.Contains(check.String(), start.Error()) {
			t.Errorf("%s: %d refusals, want the start's one, %v:\n%s", c.set, n, start, check.String())
		}
	}
}

// denying gives the test policy's one role a deny.
func denying(s string) string {
	return strings.Replace(s, `permit: ["**"]`, `permit: ["**"], deny: ["show snmp **"]`, 1)
}

// On the newest set Junos is sent its rules, so a deny is never reported as not sent: a start and check-config say
// nothing about it.
func TestAStartSaysNothingOfADenyOnTheNewestSet(t *testing.T) {
	d := newDriftTree(t)
	d.setInventory(t, "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1]}\n"+
		"  - {name: srx1, platform: juniper_junos, addresses: [127.0.0.2]}\n"+
		"key_groups:\n  - {match: {cidr: 127.0.0.0/8}, key_ref: k}\n")
	d.setPolicy(t, func(s string) string { return pinned(denying(s), platform.DefaultSet) })
	start, check := warned(t, d)
	if strings.Contains(start+check, "the deny rules of role") {
		t.Errorf("said of a deny:\n%s\n%s", start, check)
	}
}
