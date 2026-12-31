package policy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/platform/platformtest"
	"github.com/blanketfish/port49/internal/tacacs/wire"
)

// policy test says how long each reply is, and the number is the length of what port49d's encoder makes for the
// longest principal, username and device name the policy and inventory hold.
func TestTheProjectionReportSaysTheReplySize(t *testing.T) {
	const (
		long     = "user:a.much.longer.name@engineering.example.com"
		people   = "subjects:\n  - {name: s, principal: [\"user:a@example.com\", \"" + long + "\"], username: a, token_ttl: 60s}\n"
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
			p, err := parseSet([]byte("platform_set: "+platform.DefaultSet+"\n"+c.head+scopeOK+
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
		person   = "  - {name: t, principal: [\"user:a@example.com\"], username: a, token_ttl: 60s}\n"
		other    = "  - {name: s, principal: [\"user:b@example.com\"], username: b, token_ttl: 60s}\n"
		workload = "  - {name: t, principal: [\"spiffe://example.com/backup\"], username: w, token_ttl: 60s}\n"
		onFour   = "  - {subject: s, scope: four, roles: [r]}\n"
		says     = "; someone who also matches another subject gets another reply, which can be longer"
		page     = ": see https://blanketfish.github.io/port49/latest/install/device/juniper-junos/#junos-reply-size"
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

// The report that a subject's rules don't reach a platform says so in the notice's words, and nothing more.
func TestTheUnenforcedRulesReportIsPlain(t *testing.T) {
	e := env()
	e.Devices = append(e.Devices, admission.Device{Name: "srl", Platform: "nokia_srlinux"})
	p, err := Parse([]byte("platform_set: "+platformtest.Version+"\n"+scopeOK+roleOK+subjOK+grantOK), e)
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
	if len(said) != 2 {
		t.Errorf("%q", said)
	}
	for name, msg := range said {
		if strings.Contains(msg, "platform set") || strings.Contains(msg, JunosClassesPage) {
			t.Errorf("%s says more than the notice: %s", name, msg)
		}
	}
}
