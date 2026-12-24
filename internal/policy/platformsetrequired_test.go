package policy

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
)

// A policy without platform_set is refused (spec §8): the oldest set is a trap, since the operator gets old device
// settings without knowing. The error says what is missing, why, the line to write, and how to see what it changes.
func TestAPolicyWithoutPlatformSetIsRefused(t *testing.T) {
	body := scopeOK + roleOK + subjOK + grantOK
	e := env()
	e.Devices = nil
	noJunos := e
	noJunos.Devices = nil
	for _, d := range inventory() {
		if d.Platform == "arista_eos" {
			noJunos.Devices = append(noJunos.Devices, d)
		}
	}
	for _, c := range []struct {
		name         string
		env          Env
		want, wanted []string
	}{
		{"Junos devices", env(), []string{"platform_set is missing", "platform_set: " + platform.DefaultSet, "platform_set: 1.0.0",
			"port49 platform upgrade --policy FILE --inventory FILE --to " + platform.DefaultSet,
			"4 devices on juniper_junos", "login classes", JunosSetPage}, nil},
		{"no Junos", noJunos, []string{"platform_set is missing", "platform_set: " + platform.DefaultSet,
			"port49 platform upgrade --policy FILE --inventory FILE --to " + platform.DefaultSet}, []string{"login classes", JunosSetPage}},
		{"no devices", e, []string{"platform_set is missing", "platform_set: " + platform.DefaultSet}, []string{"login classes"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(body), c.env)
			if err == nil {
				t.Fatal("a policy with no platform_set loaded")
			}
			if !errors.Is(err, ErrNoPlatformSet) {
				t.Errorf("not ErrNoPlatformSet: %v", err)
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("does not say %q: %v", w, err)
				}
			}
			for _, w := range append(c.wanted, "\n", "§", "`") {
				if strings.Contains(err.Error(), w) {
					t.Errorf("says %q: %v", w, err)
				}
			}
			// Naming a set, the oldest included, loads.
			for _, set := range []string{"1.0.0", platform.DefaultSet} {
				if _, err := Parse([]byte("platform_set: "+set+"\n"+body), c.env); err != nil {
					t.Errorf("platform_set %s: %v", set, err)
				}
			}
		})
	}
}

var hasPlatformSet = regexp.MustCompile(`(?m)^platform_set:`)

// parseSet is Parse for a test body that does not care which platform set it renders with: a body with no
// platform_set line gets the line for 1.0.0, the set such a body was read with before the line was required.
// It goes last, so the line numbers in an error stay the body's own. A test of the refusal calls Parse.
func parseSet(raw []byte, env Env) (*Policy, error) {
	if !hasPlatformSet.Match(raw) {
		raw = append(append(slices.Clone(raw), '\n'), "platform_set: "+platform.OldestSet+"\n"...)
	}
	return Parse(raw, env)
}
