package policy

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/platform"
)

// A policy that names no platform set gets the oldest, and the notice says what that costs the devices in this
// inventory: nothing about Junos where there is none.
func TestThePlatformSetNotice(t *testing.T) {
	body := scopeOK + roleOK + subjOK + grantOK
	only := func(platforms ...string) Env {
		e := env()
		e.Devices = nil
		for _, d := range inventory() {
			for _, p := range platforms {
				if d.Platform == p {
					e.Devices = append(e.Devices, d)
				}
			}
		}
		return e
	}
	one := only("juniper_junos")
	one.Devices = one.Devices[:1]
	variant := only("arista_eos")
	variant.Devices = append(variant.Devices, admission.Device{Name: "v", Platform: "srx_variant"})
	const add = "port49 platform upgrade --policy FILE --inventory FILE --to " + platform.DefaultSet +
		" shows what changes, and with --write adds the line platform_set: " + platform.DefaultSet + " to the policy file"
	for _, c := range []struct {
		name, head   string
		env          Env
		want, wanted []string // what it says, and what it must not
	}{
		{"four Junos devices", "", env(), []string{"names no platform_set", "set 1.0.0, the oldest",
			"4 devices on juniper_junos are not sent", "permit and deny rules", "login class", add,
			"port49 platform export --classes"}, []string{"changes nothing"}},
		{"one Junos device", "", one, []string{"1 device on juniper_junos is not sent"}, []string{"1 devices"}},
		{"a platform based on Junos", "platforms:\n  srx_variant: {based_on: juniper_junos}\n", variant,
			[]string{"1 device on srx_variant is not sent"}, []string{"juniper_junos"}},
		{"no Junos device", "", only("arista_eos", "cisco_nxos", "cisco_iosxe"), []string{"set 1.0.0, the oldest",
			"changes nothing for the devices you have now", add}, []string{"unos", "login class"}},
		{"no device", "", only(), []string{"set 1.0.0, the oldest", add}, []string{"unos", "devices you have"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := Parse([]byte(c.head+body), c.env)
			if err != nil {
				t.Fatal(err)
			}
			got := p.PlatformSetNotice()
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("does not say %q: %s", w, got)
				}
			}
			for _, w := range append(c.wanted, "\n", "§", "`") {
				if strings.Contains(got, w) {
					t.Errorf("says %q: %s", w, got)
				}
			}
			// A pin, the oldest one included, is the author's choice.
			for _, set := range []string{platform.UnpinnedSet, platform.DefaultSet} {
				if p, err = Parse([]byte("platform_set: "+set+"\n"+c.head+body), c.env); err != nil {
					t.Fatal(err)
				}
				if got := p.PlatformSetNotice(); got != "" {
					t.Errorf("platform_set %s: %s", set, got)
				}
			}
		})
	}
}

// The report that a subject's rules don't reach a platform says so in the notice's words, and names a newer set
// only where one sends them.
func TestTheUnenforcedRulesReportIsPlain(t *testing.T) {
	e := env()
	e.Devices = append(e.Devices, admission.Device{Name: "srl", Platform: "nokia_srlinux"})
	p, err := Parse([]byte(scopeOK+roleOK+subjOK+grantOK), e)
	if err != nil {
		t.Fatal(err)
	}
	said := map[string]string{}
	for _, f := range p.UnenforcedRules(noon) {
		for _, name := range []string{"juniper_junos", "nokia_srlinux"} {
			if strings.Contains(f.Message, " on "+name+":") {
				said[name] = f.Message
			}
		}
	}
	for name, msg := range said {
		if !strings.Contains(msg, "port49 does not send the permit and deny rules") || strings.Contains(msg, "§") {
			t.Errorf("%s: %s", name, msg)
		}
	}
	if newer := "platform set " + platform.DefaultSet + " sends them"; len(said) != 2 ||
		!strings.Contains(said["juniper_junos"], newer) || strings.Contains(said["nokia_srlinux"], newer) {
		t.Errorf("%q", said)
	}
}
