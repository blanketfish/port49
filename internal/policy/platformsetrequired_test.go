package policy

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/plainwords"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/platform/platformtest"
)

// A policy that names no platform set, or one port49 does not have, is refused with the sets it has and the line to
// write (spec §8). Where the inventory has devices that get their rules at login, the refusal also says to load the
// login classes first (L101).
func TestAPolicyWithoutAPlatformSetIsRefused(t *testing.T) {
	body := scopeOK + roleOK + subjOK + grantOK
	only := func(platformName string) Env {
		e := env()
		e.Devices = nil
		for _, d := range inventory() {
			if d.Platform == platformName {
				e.Devices = append(e.Devices, d)
			}
		}
		return e
	}
	none := env()
	none.Devices = nil
	sets := strings.Join(platform.Sets(), ", ")
	missing := "platform_set is missing. It says which version of port49's settings for each device platform this policy uses, " +
		"so that an upgrade of port49 never changes what your devices get. Write platform_set: " + platform.DefaultSet +
		" at the top of the policy file"
	write := "Write platform_set: " + platform.DefaultSet + " in the policy file and run port49 policy test before you deploy it"
	first := ". The policy covers 4 juniper_junos devices. If people already log in to them through port49, load the " +
		"login classes on the devices first, or people can be locked out or get more rights than before: " + JunosClassesPage
	based := "platforms:\n  lab_junos: {based_on: juniper_junos}\n"
	basedEnv := env()
	basedEnv.Devices = []admission.Device{{Name: "j-1", Platform: "lab_junos", Addresses: inventory()[4].Addresses},
		{Name: "j-2", Platform: "lab_junos", Addresses: inventory()[5].Addresses}}
	for _, c := range []struct {
		name string
		set  string
		body string
		env  Env
		want string
	}{
		{"no set, Junos devices", "", body, env(), missing + first},
		{"no set, no Junos", "", body, only("arista_eos"), missing},
		{"no set, no devices", "", body, none, missing},
		{"no set, a platform based on Junos", "", based + body, basedEnv, missing +
			". The policy covers 2 lab_junos devices. If people already log in to them through port49, load the login classes " +
			"on the devices first, or people can be locked out or get more rights than before: " + JunosClassesPage},
		{"a set port49 does not have", "0.1.0", body, env(), "platform_set: this port49 has no platform set 0.1.0. It has " +
			sets + ". " + write + first},
		{"a set port49 does not have, no Junos", "0.1.0", body, only("cisco_nxos"), "platform_set: this port49 has no platform set 0.1.0. It has " +
			sets + ". " + write},
		{"a set from a newer port49", "9.0.0", body, env(), "platform_set: this port49 has no platform set 9.0.0. It has " +
			sets + ". Set 9.0.0 is from a newer port49, so upgrade this program first"},
		// A short version is not read as the set it starts: 1.4 is not 1.4.0.
		{"a short version", "1.4", body, env(), "platform_set: this port49 has no platform set 1.4. It has " + sets + ". " + write + first},
		{"a version with a v", "v1.4.0", body, env(), "platform_set: this port49 has no platform set v1.4.0. It has " + sets + ". " + write + first},
		{"latest", "latest", body, env(), "platform_set: this port49 has no platform set latest. It has " + sets + ". " + write + first},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw := body2(c.set, c.body)
			_, err := Parse(raw, c.env)
			if err == nil {
				t.Fatal("the policy loaded")
			}
			if err.Error() != c.want {
				t.Errorf("the refusal is\n%s\nwant\n%s", err, c.want)
			}
			if (c.set == "") != errors.Is(err, ErrNoPlatformSet) {
				t.Errorf("errors.Is(err, ErrNoPlatformSet) is %v for set %q", errors.Is(err, ErrNoPlatformSet), c.set)
			}
			for _, w := range []string{"\n", "§", "`"} {
				if strings.Contains(err.Error(), w) {
					t.Errorf("says %q: %v", w, err)
				}
			}
			if words := plainwords.Find(err.Error()); len(words) > 0 {
				t.Errorf("uses words a reader may not know: %v", words)
			}
		})
	}
	// A set port49 has loads.
	for _, set := range []string{platformtest.Version, platform.DefaultSet} {
		if _, err := Parse(body2(set, body), env()); err != nil {
			t.Errorf("platform_set %s: %v", set, err)
		}
	}
}

// body2 is a policy body with platform_set set, or none where set is empty.
func body2(set, body string) []byte {
	if set == "" {
		return []byte(body)
	}
	return []byte("platform_set: " + set + "\n" + body)
}

var hasPlatformSet = regexp.MustCompile(`(?m)^platform_set:`)

// parseSet is Parse for a test body that does not care which platform set it renders with: a body with no
// platform_set line gets the line for the newest set.
// It goes last, so the line numbers in an error stay the body's own. A test of the refusal calls Parse.
func parseSet(raw []byte, env Env) (*Policy, error) {
	if !hasPlatformSet.Match(raw) {
		raw = append(append(slices.Clone(raw), '\n'), "platform_set: "+platform.DefaultSet+"\n"...)
	}
	return Parse(raw, env)
}

// parseOlder is parseSet for a body that needs Junos sent no rules, as the test-only set does.
func parseOlder(raw []byte, env Env) (*Policy, error) {
	if !hasPlatformSet.Match(raw) {
		raw = append(append(slices.Clone(raw), '\n'), "platform_set: "+platformtest.Version+"\n"...)
	}
	return Parse(raw, env)
}

// mustParseOlder is mustParse on the test-only set.
func mustParseOlder(t *testing.T, body string) *Policy {
	t.Helper()
	p, err := parseOlder([]byte(body), env())
	if err != nil {
		t.Fatal(err)
	}
	return p
}
