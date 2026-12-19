package policy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/tacacs/wire"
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
			". Do not add platform_set to a live policy yet: moving Junos devices already in use has not been measured, and the " +
				"wrong order can lock people out. First try it apart from the live system, with its own broker and store, and " +
				"one device: " + JunosSetPage},
			// No command to run: half the steps here could lock people out.
			[]string{"changes nothing", "--write", "--classes", "port49 platform", "port49 policy"}},
		{"one Junos device", "", one, []string{"1 device on juniper_junos is not sent"}, []string{"1 devices"}},
		{"a platform based on Junos", "platforms:\n  srx_variant: {based_on: juniper_junos}\n", variant,
			[]string{"1 device on srx_variant is not sent"}, []string{"juniper_junos"}},
		// Set 1.4.0 adds config checks to arista_eos and cisco_iosxe and nothing else: no reply changes, and the operator is told
		// what does.
		{"no Junos device", "", only("arista_eos", "cisco_nxos", "cisco_iosxe"), []string{"set 1.0.0, the oldest",
			"changes no reply for the devices you have now. port49 devices check-config reports more problems in their configuration",
			add, "Junos settings even if you have no Junos device", "config checks even if you have none of those devices",
			"port49 policy diff asks you to acknowledge them"}, []string{"not sent", "login class", "changes nothing"}},
		{"only a platform that is the same in both sets", "", only("cisco_nxos"), []string{"set 1.0.0, the oldest",
			"changes nothing for the devices you have now", add}, []string{"check-config", "changes no reply", "not sent"}},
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

// policy test says how long each reply is, and the number is the length of what port49d's encoder makes for the
// longest principal, username and device name the policy and inventory hold.
func TestTheProjectionReportSaysTheReplySize(t *testing.T) {
	const (
		long     = "user:a.much.longer.name@engineering.example.com"
		people   = "subjects:\n  - {name: s, identity: [\"user:a@example.com\", \"" + long + "\"], username: a, token_ttl: 60s}\n"
		group    = "subjects:\n  - {name: s, group: netops, token_ttl: 60s}\n"
		readonly = `permit: ["show version"]`
	)
	variant := env()
	for i := range variant.Devices {
		if variant.Devices[i].Platform == "juniper_junos" {
			variant.Devices[i].Platform = "srx_variant"
		}
	}
	long2 := env()
	long2.Devices[5].Name = "srx-fw-with-a-much-longer-name-05"
	for _, c := range []struct {
		name, head, role, subjects, grant string
		env                               Env
		principal, username, device       string // what the longest reply is filled with
		says                              string // how the size is said, with N for the number
		over                              bool
	}{
		{"a deny", "", `permit: ["show **"], deny: ["show configuration **"]`, subjOK, "", env(),
			"user:a@example.com", "a", "srx-fw-04", "the reply is N bytes", true},
		{"a short list of permits", "", `permit: ["show version", "show interfaces **", "show route **"]`, subjOK, "", env(),
			"user:a@example.com", "a", "srx-fw-04", "the reply is N bytes", false},
		{"a role's attribute", "", readonly + `, attributes: {juniper_junos: ["home-directory*/role"]}`, subjOK, "", env(),
			"user:a@example.com", "a", "srx-fw-04", "the reply is N bytes", false},
		{"a grant adds an attribute", "", readonly, subjOK, `{juniper_junos: ["home-directory*/grant"]}`, env(),
			"user:a@example.com", "a", "srx-fw-04", "the reply is N bytes", false},
		{"a grant's attribute in place of the role's", "", readonly + `, attributes: {juniper_junos: ["home-directory*/role"]}`,
			subjOK, `{juniper_junos: ["home-directory*/the/grants/longer/one"]}`, env(),
			"user:a@example.com", "a", "srx-fw-04", "the reply is N bytes", false},
		{"a platform based on Junos", "platforms:\n  srx_variant: {based_on: juniper_junos}\n", readonly, subjOK,
			`{srx_variant: ["home-directory*/grant"]}`, variant,
			"user:a@example.com", "a", "srx-fw-04", "the reply is N bytes", false},
		{"one principal and the level", "", readonly, subjOK,
			`{juniper_junos: ["home-directory*/{principal}/{username}/{privilege}"]}`, env(),
			"user:a@example.com", "a", "srx-fw-04", "the reply is N bytes", false},
		{"the longer of two principals", "", readonly, people, `{juniper_junos: ["home-directory*{principal}{principal}"]}`, env(),
			long, "a", "srx-fw-04", "the longest reply is N bytes", false},
		{"the longest device name", "", readonly, subjOK, `{juniper_junos: ["home-directory*/{device}"]}`, long2,
			"user:a@example.com", "a", long2.Devices[5].Name, "the longest reply is N bytes", false},
		// Nobody knows offline who is in a group: what is sent is longer than the number.
		{"a group", "", readonly, group, `{juniper_junos: ["home-directory*{principal}/{username}"]}`, env(),
			"", "", "srx-fw-04", "the reply is at least N bytes, plus the {username} and {principal} port49d fills in at login", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			grant := "grants:\n  - {subject: s, scope: all_devices, roles: [r]}\n"
			if c.grant != "" {
				grant = "grants:\n  - {subject: s, scope: all_devices, roles: [r], attributes: " + c.grant + "}\n"
			}
			p, err := Parse([]byte("platform_set: "+platform.DefaultSet+"\n"+c.head+scopeOK+
				"roles:\n  - {name: r, privilege: readonly, "+c.role+"}\n"+c.subjects+grant), c.env)
			if err != nil {
				t.Fatal(err)
			}
			res, err := p.ResolveSubject("s", p.env.Devices[4], noon)
			if err != nil {
				t.Fatal(err)
			}
			attrs, err := res.Blob.SessionAttributes(engine.Values{Username: c.username, Principal: c.principal, Device: c.device})
			if err != nil {
				t.Fatal(err)
			}
			sent := wire.AuthorResponse{Status: wire.AuthorStatusPassAdd}
			for _, a := range attrs {
				sent.Args = append(sent.Args, []byte(a))
			}
			n := len(sent.Encode())
			want := "; " + strings.ReplaceAll(c.says, "N", fmt.Sprint(n))
			if c.over {
				want += ReplySizeWarning
			}
			reports := 0
			for _, f := range p.Projections(noon) {
				if f.Kind == FindingProjection {
					if reports++; !strings.HasSuffix(f.Message, want) {
						t.Errorf("does not end %q: %s", want, f.Message)
					}
				}
			}
			if reports != 1 {
				t.Errorf("%d reports", reports)
			}
			if c.over && c.principal != "" && n <= 255 {
				t.Errorf("%d bytes is not over the limit", n)
			}
		})
	}
}

// Someone who matches two subjects gets one reply made from both, so a size of one subject alone says so: only
// where another subject the same person can match has a grant on the same device.
func TestTheReplySizeSaysThatAnotherSubjectChangesIt(t *testing.T) {
	const (
		scopes = "scopes:\n  - {name: four, match: {name: srx-fw-04}, on_missing: exclude}\n" +
			"  - {name: five, match: {name: srx-fw-05}, on_missing: exclude}\n"
		roles = "roles:\n  - {name: r, privilege: readonly, permit: [\"show version\"]}\n" +
			"  - {name: long, privilege: readonly, permit: [\"show **\"], deny: [\"show configuration **\"]}\n"
		one      = "  - {name: s, group: netops, token_ttl: 60s}\n"
		two      = "  - {name: t, group: backbone, token_ttl: 60s}\n"
		person   = "  - {name: t, identity: [\"user:a@example.com\"], username: a, token_ttl: 60s}\n"
		other    = "  - {name: s, identity: [\"user:b@example.com\"], username: b, token_ttl: 60s}\n"
		workload = "  - {name: t, identity: [\"spiffe://example.com/backup\"], username: w, token_ttl: 60s}\n"
		onFour   = "  - {subject: s, scope: four, roles: [r]}\n"
		says     = "; someone who also matches another subject gets another reply, which can be longer"
		page     = ": see https://blanketfish.github.io/port49/latest/admin/platform-sets/#junos-reply-size"
	)
	for _, c := range []struct {
		name, subjects, grants string
		want                   map[string]string // how each subject's line ends
	}{
		{"one subject", one, onFour, map[string]string{"s": " bytes"}},
		{"two groups on one device", one + two, onFour + "  - {subject: t, scope: four, roles: [r]}\n",
			map[string]string{"s": " bytes" + says + page, "t": " bytes" + says + page}},
		{"two groups on two devices", one + two, onFour + "  - {subject: t, scope: five, roles: [r]}\n",
			map[string]string{"s": " bytes", "t": " bytes"}},
		{"a person and a group", one + person, onFour + "  - {subject: t, scope: four, roles: [r]}\n",
			map[string]string{"s": " bytes" + says + page, "t": " bytes" + says + page}},
		// Nobody is two identities, and a workload is in no people's group.
		{"two people", other + person, onFour + "  - {subject: t, scope: four, roles: [r]}\n",
			map[string]string{"s": " bytes", "t": " bytes"}},
		{"a group and a workload", one + workload, onFour + "  - {subject: t, scope: four, roles: [r]}\n",
			map[string]string{"s": " bytes", "t": " bytes"}},
		{"a grant that has ended", one + two, onFour + "  - {subject: t, scope: four, roles: [r], expires: 2020-01-01}\n",
			map[string]string{"s": " bytes"}},
		// The warning links to the page already.
		{"a long reply", one + two, "  - {subject: s, scope: four, roles: [long]}\n  - {subject: t, scope: four, roles: [r]}\n",
			map[string]string{"s": " bytes" + says + ReplySizeWarning, "t": " bytes" + says + page}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := mustParse(t, "platform_set: "+platform.DefaultSet+"\n"+scopes+roles+"subjects:\n"+c.subjects+"grants:\n"+c.grants)
			got := map[string]string{}
			for _, f := range p.Projections(noon) {
				if f.Kind == FindingProjection {
					name := strings.Split(f.Message, `"`)[1]
					if got[name] != "" {
						t.Errorf("%s has two lines: %s", name, f.Message)
					}
					got[name] = f.Message
				}
			}
			if len(got) != len(c.want) {
				t.Errorf("%d lines, want %d", len(got), len(c.want))
			}
			for name, want := range c.want {
				if _, size, _ := strings.Cut(got[name], "; the reply is "); strings.TrimLeft(size, "0123456789") != want {
					t.Errorf("%s: the size does not end %q: %s", name, want, got[name])
				}
			}
		})
	}
}

// The warning starts where the encoded reply passes 255 bytes, and not where the attributes alone do.
func TestTheReplySizeWarningCountsWhatIsSent(t *testing.T) {
	p := mustParse(t, "platform_set: "+platform.DefaultSet+"\n"+scopeOK+roleOK+subjOK+grantOK)
	for length, warned := range map[int]bool{248: false, 249: true} { // and 6 bytes, and 1 for the attribute
		res := Resolution{Blob: engine.Blob{Attributes: []string{strings.Repeat("x", length)}}}
		if got := p.replySize(p.subs["s"], p.env.Devices[4], res, noon); strings.Contains(got, "lock the user out") != warned {
			t.Errorf("%d: %s", length, got)
		}
	}
	for _, want := range []string{"production report", "Junos hardware", "which total", "#junos-reply-size"} {
		if !strings.Contains(ReplySizeWarning, want) {
			t.Errorf("the warning does not say %q", want)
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
	if newer := "platform set " + platform.DefaultSet + " sends them. Before you change it, read " + JunosSetPage; len(said) != 2 ||
		!strings.Contains(said["juniper_junos"], newer) || strings.Contains(said["nokia_srlinux"], newer) {
		t.Errorf("%q", said)
	}
}

// What differs between two adapters is told apart by whether the config checks are all of it: a notice may say "no reply
// changes" only then, and the decision is the adapters' own, not a platform's name.
func TestADifferenceInOnlyTheConfigChecksIsSaidApart(t *testing.T) {
	base := platform.Dialect{}
	withChecks := platform.Dialect{ConfigChecks: []platform.ConfigCheck{{Match: "x"}}}
	other := platform.Dialect{ConfigChecks: []platform.ConfigCheck{{Match: "x"}}, PrivilegeAttributes: []string{"a"}}
	for _, c := range []struct {
		name    string
		was, is platform.Dialect
		want    setChange
	}{
		{"the same", base, base, changeNone},
		{"only the checks", base, withChecks, changeChecksOnly},
		{"the checks and more", base, other, changeOther},
		{"more without the checks", base, platform.Dialect{PrivilegeAttributes: []string{"a"}}, changeOther},
	} {
		if got := dialectChange(c.was, c.is); got != c.want {
			t.Errorf("%s: dialectChange = %v, want %v", c.name, got, c.want)
		}
	}
}
