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
		!strings.Contains(start.Error(), "1 device on juniper_junos is not sent") || strings.Contains(start.Error(), "\n") {
		t.Fatalf("the start: %v", start)
	}
	var check bytes.Buffer
	if n := checkConfig(d.cfgPath, config.RoleDaemon, &check); n != 1 || !strings.Contains(check.String(), start.Error()) ||
		!strings.Contains(check.String(), "a start would fail") {
		t.Errorf("%d refusals, want the start's one, %v:\n%s", n, start, check.String())
	}
	d.setPolicy(t, func(s string) string { return pinned(s, "1.3.0") })
	if start, check := warned(t, d); strings.Contains(start+check, "platform_set") {
		t.Errorf("said of a policy that names one:\n%s\n%s", start, check)
	}
}
