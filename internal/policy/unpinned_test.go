package policy

import (
	"fmt"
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
		" --write on a copy of the policy"
	for _, c := range []struct {
		name, head   string
		env          Env
		want, wanted []string // what it says, and what it must not
	}{
		{"four Junos devices", "", env(), []string{"names no platform_set", "set 1.0.0, the oldest",
			"4 devices on juniper_junos are not sent", "permit and deny rules", "login class", "any attributes: in this policy",
			"Do not add platform_set: " + platform.DefaultSet + " to the live policy file yet", "unable to run commands", JunosSetSteps},
			// The steps are on the page: half of them here could lock people out.
			[]string{"changes nothing", "--write", "--classes"}},
		{"one Junos device", "", one, []string{"1 device on juniper_junos is not sent"}, []string{"1 devices"}},
		{"a platform based on Junos", "platforms:\n  srx_variant: {based_on: juniper_junos}\n", variant,
			[]string{"1 device on srx_variant is not sent"}, []string{"juniper_junos"}},
		{"no Junos device", "", only("arista_eos", "cisco_nxos", "cisco_iosxe"), []string{"set 1.0.0, the oldest",
			"changes nothing for the devices you have now", add, "Junos settings even if you have no Junos device",
			"port49 policy diff asks you to acknowledge them"}, []string{"not sent", "login class"}},
		{"no device", "", only(), []string{"set 1.0.0, the oldest", add}, []string{"not sent", "devices you have now"}},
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

// policy test says how long each reply is, and what a long one can do: a readonly role with one deny is over 255
// bytes on the newest set, and the same role with a short list of permits is not.
func TestTheProjectionReportSaysTheReplySize(t *testing.T) {
	for role, want := range map[string]string{
		`permit: ["show **"], deny: ["show configuration **"]`: "; the reply is 263 bytes: on Junos hardware more than " +
			"255 may lock the user out, so try this user on one device first",
		`permit: ["show version", "show interfaces **", "show route **"]`: "; the reply is 109 bytes",
	} {
		p, err := Parse([]byte("platform_set: "+platform.DefaultSet+"\n"+scopeOK+"roles:\n  - {name: r, privilege: readonly, "+
			role+"}\n"+subjOK+grantOK), env())
		if err != nil {
			t.Fatal(err)
		}
		// The size is the sum of what explain prints.
		res, err := p.ResolveSubject("s", p.env.Devices[4], noon)
		if err != nil {
			t.Fatal(err)
		}
		sum := 0
		for _, a := range res.Attributes {
			sum += len(a.Attribute)
		}
		if !strings.Contains(want, fmt.Sprintf("is %d bytes", sum)) {
			t.Errorf("%s: the attributes are %d bytes", role, sum)
		}
		n := 0
		for _, f := range p.Projections(noon) {
			if f.Kind == FindingProjection {
				if n++; !strings.HasSuffix(f.Message, want) {
					t.Errorf("does not end %q: %s", want, f.Message)
				}
			}
		}
		if n != 1 {
			t.Errorf("%d reports", n)
		}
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
	if newer := "platform set " + platform.DefaultSet + " sends them. Before you change it, read " + JunosSetSteps; len(said) != 2 ||
		!strings.Contains(said["juniper_junos"], newer) || strings.Contains(said["nokia_srlinux"], newer) {
		t.Errorf("%q", said)
	}
}
