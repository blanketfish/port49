package policy

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/platform/platformtest"
)

func explained(t *testing.T, p *Policy, subject, principal, device, line string, attrs bool) (Explanation, string) {
	t.Helper()
	e, err := p.Explain(subject, principal, device, line, noon)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	e.Render(&buf, attrs)
	oneVerdict(t, buf.String())
	return e, buf.String()
}

// oneVerdict checks spec §12's "exactly one reason": one line of the output
// is a verdict.
func oneVerdict(t *testing.T, out string) {
	t.Helper()
	n := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "permit ") || strings.HasPrefix(l, "deny ") || strings.HasPrefix(l, "refused ") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("explain printed %d verdicts, not one:\n%s", n, out)
	}
}

func mustContain(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("explain output lacks %q:\n%s", w, out)
		}
	}
}

// explain names exactly one reason and the rule and role behind it, and for a
// denied command, the roles that would permit it (spec §12).
func TestExplainNamesOneReasonAndWhoWouldPermit(t *testing.T) {
	p := spec11(t, spec11Raw(t))
	e, out := explained(t, p, "noc_tier1", "", "leaf-01", "reload", false)
	if e.Outcome.Reason != decision.NoRuleMatched {
		t.Fatalf("%+v", e.Outcome)
	}
	mustContain(t, out, "deny no_rule_matched", "rule        no permit matches", "permitted by network_admin",
		"grants      all_devices [no_disruptive read_only]; dc_fabric [interface_tech] expires 2026-12-01T00:00:00.000Z")
	_, out = explained(t, p, "noc_tier1", "", "srx-fw-04", "show chassis cluster status", false)
	mustContain(t, out, "deny no_permit_dominates_deny",
		"rule        show chassis cluster ** (cve_2026_xxxx) [3 3 3 0]",
		"permit      show ** (read_only) [3 0 0 0] does not dominate it",
		"cve_2026_xxxx (attached by srx_unpatched)",
		"permitted by cve_2026_xxxx_assess, network_admin, read_only")
}

// explain says what the device will not honor rather than reporting a
// decision it will not see (spec §4, §5.6, §12): a pipeline on a platform that
// applies modifiers itself, and any command, a revocation or a ceiling on a
// platform that authorizes sessions only.
func TestExplainSaysWhatTheDeviceWillNotHonor(t *testing.T) {
	p := spec11(t, spec11Raw(t))
	_, out := explained(t, p, "netops_admins", "", "leaf-01", "show run | redirect ftp://x", false)
	mustContain(t, out, "permit permit_dominates", "note: arista_eos never sends port49 a command with its |", "port49 refuses it for every role; use | include",
		"note: we haven't tested whether arista_eos asks port49 about commands typed in configuration mode")
	_, out = explained(t, p, "svc_oxidized", "", "srx-fw-04", "show chassis hardware", false)
	mustContain(t, out, "note: juniper_junos does not send per-command authorization",
		"none of them reaches a live session there")
	_, out = explained(t, p, "noc_tier1", "", "srx-fw-22", "", false)
	mustContain(t, out, "srx_unpatched selected this device because its version could not be compared")
}

// Decision 21: on a platform that authorizes sessions only, explain names
// every post-login control that does not reach a live session, for a
// command and for the session alike (spec §5.6).
func TestExplainStatesDecision21sLimit(t *testing.T) {
	p := spec11(t, bytes.Replace(spec11Raw(t), []byte("platform_set: "+platform.DefaultSet), []byte("platform_set: "+platformtest.Version), 1))
	for _, line := range []string{"show chassis hardware", ""} {
		_, out := explained(t, p, "svc_oxidized", "", "srx-fw-04", line, false)
		mustContain(t, out, "note: juniper_junos does not send per-command authorization",
			"the end of the longest session, a revocation, a username change and the warning before a session ends each act at the "+
				"next authorization request", "which the device makes after login only where authorization-time-interval is set")
		// Junos re-authorizes with authorization-time-interval set (L36) whether
		// or not the platform set projects; a non-projected Junos has no classes.
		mustContain(t, out, "authorization-time-interval", "L36-juniper_", "L40-juniper_", "close it on the device",
			"Otherwise none of them reaches a live session there")
		if strings.Contains(out, "idle-timeout") {
			t.Errorf("%q: a platform that projects nothing is told of a class idle-timeout:\n%s", line, out)
		}
	}
}

// A platform that is not Junos is told only what is known of it: nothing
// measured says its device makes an authorization request after login.
func TestSessionOnlyLimitOnAnotherPlatformClaimsNoJunosFact(t *testing.T) {
	// juniper_evo is not juniper_junos: L36 measured only the latter.
	for _, name := range []string{"some_other_os", "juniper_evo"} {
		got := sessionOnlyLimit(name, platform.Dialect{Supports: []string{"session"}})
		for _, want := range []string{"is not known to make one", "do not rely on any of them to reach a live session there"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: want %q in %q", name, want, got)
			}
		}
		for _, bad := range []string{"authorization-time-interval", "makes none after login"} {
			if strings.Contains(got, bad) {
				t.Errorf("%s: found %q in %q", name, bad, got)
			}
		}
	}
}

// With no command, explain shows what the login would be told, each attribute
// with where it came from (spec §6, "Diagnosing an unfamiliar vendor").
func TestExplainShowsTheSessionAttributes(t *testing.T) {
	p := spec11(t, spec11Raw(t))
	_, out := explained(t, p, "svc_oxidized", "", "leaf-01", "", false)
	mustContain(t, out, "permit context_matched (session)", "level       admin; max_privilege none",
		"priv-lvl=15", "(mandatory)  <- platform arista_eos, level admin")
	_, out = explained(t, p, "noc_tier1", "", "leaf-01", "show version", true)
	mustContain(t, out, "permit permit_dominates", "session attributes that would be returned:",
		"priv-lvl=15                      (mandatory)  <- platform arista_eos, level operator")
}

// A quarantined device is explained as the mint answers it, with every cause
// the device failed at load (spec §10).
func TestExplainNamesAQuarantinedDevice(t *testing.T) {
	p := mustParse(t, unmappedLevel+`
scopes: [{name: all_devices, match: {}}]
roles: [{name: op, privilege: unmapped, permit: [show **]}]
subjects: [{name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [op]}]`)
	_, out := explained(t, p, "s", "", "leaf-01", "show version", false)
	mustContain(t, out, "deny device_quarantined", "leaf-01 (arista_eos) fails a joint check now",
		"level unmapped has no rendering on arista_eos")
	_, out = explained(t, p, "s", "", "srx-fw-04", "show version", false)
	mustContain(t, out, "permit permit_dominates")
}

// Quarantine is time-scoped: explain answers at the time it is asked about. A
// quarantine an expiry will bring on is a note beside the answer that holds
// until then; after it, the device is explained as quarantined.
func TestExplainAnswersAQuarantineAtTheTimeAsked(t *testing.T) {
	p := mustParse(t, unmappedLevel+`
scopes: [{name: all_devices, match: {}}, {name: dc, match: {site: dc1}}]
roles:
  - {name: op, privilege: unmapped, permit: [show **]}
  - {name: adm, privilege: admin, permit: ["**"]}
subjects: [{name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}]
grants:
  - {subject: s, scope: all_devices, roles: [op], expires: 2026-11-01}
  - {subject: s, scope: dc, roles: [adm], expires: 2026-10-01}`)
	_, out := explained(t, p, "s", "", "leaf-01", "show version", false)
	mustContain(t, out, "permit permit_dominates",
		"note: will be quarantined from 2026-10-01T00:00:00.000Z, when grant dc [adm] expires: ")
	e, err := p.Explain("s", "", "leaf-01", "show version", time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	e.Render(&buf, false)
	oneVerdict(t, buf.String())
	mustContain(t, buf.String(), "deny device_quarantined", "level unmapped has no rendering on arista_eos")
	if strings.Contains(buf.String(), "will be quarantined") {
		t.Errorf("a current entry is a cause, not a note:\n%s", buf.String())
	}
}

// A principal with no subject and a subject with no grant on the device are
// no_grants_matched; a device not in inventory is an error, not a denial.
func TestExplainNoGrants(t *testing.T) {
	p := spec11(t, spec11Raw(t))
	_, out := explained(t, p, "", "user:mallory@example.com", "leaf-01", "show version", false)
	mustContain(t, out, "deny no_grants_matched")
	_, out = explained(t, p, "security_ir", "", "leaf-01", "show version", false)
	mustContain(t, out, "deny no_grants_matched", "security_ir holds no grant whose scope selects leaf-01")
	if _, err := p.Explain("noc_tier1", "", "nowhere", "show version", noon); err == nil {
		t.Fatal("a device not in inventory is an error")
	}
	if _, err := p.Explain("nobody", "", "leaf-01", "show version", noon); err == nil {
		t.Fatal("an undeclared subject is an error")
	}
}

// A permit explain cannot compile is a defect it reports, never a role it
// drops: "permitted by none" would send an operator after the wrong thing.
func TestExplainReportsAPermitItCannotCompile(t *testing.T) {
	p := spec11(t, spec11Raw(t))
	p.roles["network_admin"].Permit = append(p.roles["network_admin"].Permit, "** reload")
	if _, err := p.Explain("noc_tier1", "", "leaf-01", "reload", noon); err == nil {
		t.Fatal("a permit that does not parse was dropped silently")
	}
}

// explain answers what the mint would: where the broker refuses the session
// reply, explain says refused with the mint item error, not permit, on the
// session and on a command alike.
func TestExplainNamesTheMintItemError(t *testing.T) {
	policy := func(attr string) *Policy {
		p, err := parseSet([]byte(`
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: admin, permit: ["**"], attributes: {arista_eos: ["`+attr+`"]}}]
subjects: [{name: s, principal: "user:s@example.com", username: a_rather_long_username, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]`), Env{Devices: append(inventory(),
			admission.Device{Name: "sw=1", Platform: "arista_eos", Addresses: []netip.Addr{netip.MustParseAddr("10.9.9.9")}})})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	long, unsafe := policy("home-directory*"+strings.Repeat("x", 220)+"{username}"), policy("home-directory*{device}")
	for _, line := range []string{"", "show version"} {
		_, out := explained(t, long, "s", "", "leaf-01", line, false)
		mustContain(t, out, "refused attribute_too_long", "the broker mints no token")
		_, out = explained(t, unsafe, "", "user:s@example.com", "sw=1", line, false)
		mustContain(t, out, "refused attribute_unsafe")
		_, out = explained(t, unsafe, "s", "", "leaf-01", line, false)
		mustContain(t, out, "permit ")
	}
}

// NX-OS never displays server_msg (spec §15, L2), so the ceiling warning and
// the revocation notices reach nobody there, and explain says so.
func TestExplainSaysNXOSShowsNoServerMsg(t *testing.T) {
	p := mustParse(t, `
scopes: [{name: all_devices, match: {}}]
roles: [{name: ro, privilege: readonly, permit: [show **]}]
subjects: [{name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [ro]}]`)
	for _, line := range []string{"", "show version"} {
		_, out := explained(t, p, "s", "", "nx-01", line, false)
		mustContain(t, out, "note: cisco_nxos never displays port49's server_msg",
			"tests/lab/results/L2-cisco_nxos.md")
		_, out = explained(t, p, "s", "", "leaf-01", line, false)
		if strings.Contains(out, "server_msg") {
			t.Errorf("arista_eos displays server_msg:\n%s", out)
		}
	}
}

// A pipe stage denial names the stage; "permitted by" is about command
// permits, which already match, so it is not printed.
func TestExplainAPipeDenialNamesNoPermitters(t *testing.T) {
	p := mustParse(t, `
scopes: [{name: all_devices, match: {}}]
roles: [{name: ro, privilege: readonly, permit: [show **], pipe: {permit: [include *]}}]
subjects: [{name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [ro]}]`)
	_, out := explained(t, p, "s", "", "leaf-01", "show run | redirect x", false)
	mustContain(t, out, "deny pipe_stage_denied", "stage       1")
	if strings.Contains(out, "permitted by") {
		t.Errorf("a pipe denial printed permitted by:\n%s", out)
	}
}

// An inventory device with no platform is answered as the broker answers it,
// device_unconfigured, after the grants and before the quarantine; a subject
// with no grant there still hears no_grants_matched.
func TestExplainNamesADeviceWithNoPlatform(t *testing.T) {
	p, err := parseSet([]byte(`
scopes: [{name: all_devices, match: {}}, {name: nx, match: {platform: cisco_nxos}}]
roles: [{name: ro, privilege: readonly, permit: [show **]}]
subjects:
  - {name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}
  - {name: other, principal: "user:o@example.com", username: o, token_ttl: 60s}
grants: [{subject: s, scope: all_devices, roles: [ro]}, {subject: other, scope: nx, roles: [ro]}]`),
		Env{Devices: append(inventory(), admission.Device{Name: "bare", Addresses: []netip.Addr{netip.MustParseAddr("10.9.9.8")}})})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"", "show version"} {
		_, out := explained(t, p, "s", "", "bare", line, false)
		mustContain(t, out, "refused device_unconfigured", "inventory gives this device no platform")
		if strings.Contains(out, "device_quarantined") {
			t.Errorf("the broker answers device_unconfigured, not the quarantine:\n%s", out)
		}
		_, out = explained(t, p, "other", "", "bare", line, false)
		mustContain(t, out, "deny no_grants_matched")
	}
}

// A group subject has no principal until plan 7 reads the directory, so a
// session attribute naming {principal} is checked with it empty, and explain
// says so rather than promise a member's longer principal fits.
func TestExplainSaysAGroupSubjectIsCheckedWithoutAPrincipal(t *testing.T) {
	p := mustParse(t, `
scopes: [{name: all_devices, match: {}}]
roles: [{name: ro, privilege: readonly, permit: [show **], attributes: {cisco_nxos: ["home-directory*{principal}"]}}]
subjects:
  - {name: g, group: "CN=g,OU=Groups,DC=example,DC=com", token_ttl: 60s}
  - {name: s, principal: "user:s@example.com", username: s, token_ttl: 60s}
grants: [{subject: g, scope: all_devices, roles: [ro]}, {subject: s, scope: all_devices, roles: [ro]}]`)
	_, out := explained(t, p, "g", "", "nx-01", "", false)
	mustContain(t, out, "note: g is a group subject", "{principal} was filled in empty", "--principal")
	_, out = explained(t, p, "s", "", "nx-01", "", false)
	if strings.Contains(out, "filled in empty") {
		t.Errorf("a subject with an identity is checked with it:\n%s", out)
	}
}

// explain says the session's max_session_age ceiling and where it comes from
// (spec §5.6, §12).
func TestExplainSaysTheSessionAge(t *testing.T) {
	for _, tc := range []struct {
		ages []string
		want string
	}{
		{[]string{"2h", ""}, "session     max_session_age the lesser of 2h0m0s and session.max_session_age_default"},
		{[]string{"2h", "8h"}, "session     max_session_age 2h0m0s (the least of its roles')"},
		{[]string{"never", ""}, "session     max_session_age session.max_session_age_default (no role names a finite one)"},
		{[]string{"never"}, "session     max_session_age never (every role says never)"},
	} {
		_, out := explained(t, sessionAgePolicy(t, tc.ages...), "s", "", "leaf-01", "", false)
		mustContain(t, out, tc.want)
	}
}

// Answer is the one verdict and reason an explanation gives, in Render's
// order, or the mint error the broker would answer instead (plan 7c).
func TestAnswerIsRendersVerdict(t *testing.T) {
	at := time.Date(2026, 10, 2, 3, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		e       Explanation
		verdict string
		reason  decision.Reason
		mintErr string
	}{
		{Explanation{Revoked: at}, "deny", decision.CredentialRevoked, ""},
		{Explanation{Refused: "no_key_group"}, "deny", decision.DeviceUnknown, ""},
		{Explanation{Quarantined: true}, "deny", decision.DeviceQuarantined, ""},
		{Explanation{NoGrants: true}, "deny", decision.NoGrantsMatched, ""},
		{Explanation{MintError: "attribute_too_long"}, "", "", "attribute_too_long"},
	} {
		v, r, m := c.e.Answer()
		if v != c.verdict || r != c.reason || m != c.mintErr {
			t.Errorf("%+v: %s %s %s", c.e, v, r, m)
		}
	}
	var b strings.Builder
	Explanation{Subject: "user:alice@example.com", Device: "leaf1", Revoked: at}.Render(&b, false)
	if !strings.HasPrefix(b.String(), "deny credential_revoked\n  a revocation stands against user:alice@example.com "+
		"since 2026-10-02T03:00:00Z") {
		t.Fatalf("%q", b.String())
	}
	b.Reset()
	Explanation{Subject: "ops", Device: "leaf1", NoGrants: true}.Render(&b, false)
	if got := b.String(); strings.Contains(got, "()") || !strings.Contains(got, "selects leaf1;") {
		t.Fatalf("a no-grant answer with no platform: %q", got)
	}
}

// wouldPermit compiles each role's permits once per platform per policy and
// keeps them (spec §13 decision 34; pre-flight M15): a second denied explain
// on the platform compiles nothing and gives the same answer.
func TestWouldPermitCompilesOncePerPlatform(t *testing.T) {
	p := mustParse(t, `
scopes: [{name: all_devices, match: {}}]
roles: [{name: ops, privilege: admin, permit: ["reload **"]}, {name: ro, privilege: readonly, permit: [show **]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [ro]}]`)
	first, err := p.wouldPermit("reload now", "arista_eos")
	if err != nil || strings.Join(first, " ") != "ops" {
		t.Fatalf("%v %v", first, err)
	}
	second, err := p.wouldPermit("reload now", "arista_eos")
	n := 0
	p.permitsAlone.Range(func(any, any) bool { n++; return true })
	if err != nil || strings.Join(second, " ") != "ops" || n != 1 {
		t.Fatalf("%v %v; %d platform(s) compiled", second, err, n)
	}
	// The second call hands back the very programs the first compiled.
	m1, err1 := p.permitPrograms("arista_eos")
	m2, err2 := p.permitPrograms("arista_eos")
	if err1 != nil || err2 != nil || m1["ops"] == nil || m1["ops"] != m2["ops"] || m1["ro"] != m2["ro"] {
		t.Fatalf("permitPrograms compiled again: %v %v", err1, err2)
	}
}

// A no-grant answer does no per-policy work past the grants: it works out
// no hidden values, so it costs what an unknown device's does and its time
// says nothing of which devices exist (plan 7c review C1). An answer that
// quotes the line does, from HiddenValues, which is worked out once per
// policy.
func TestANoGrantExplainWorksOutNoHiddenValues(t *testing.T) {
	p := mustParse(t, `
scopes: [{name: lab, match: {site: lab}, on_missing: exclude}]
roles: [{name: r, permit: ["show **"], deny: ["snmp-server community public **"]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: lab, roles: [r]}]`)
	ng, err := p.Explain("s", "", "srx-fw-22", "show version", noon)
	if err != nil || !ng.NoGrants || ng.hidden != nil {
		t.Fatalf("no grant: %+v %v", ng, err)
	}
	granted, err := p.Explain("s", "", "srx-lab-01", "show version", noon)
	if err != nil || !slices.Contains(granted.hidden, "public") {
		t.Fatalf("granted: hidden %v %v", granted.hidden, err)
	}
	// Memoized: a second read is the first's value, not worked out again.
	p.hiddenValues = []string{"sentinel"}
	if got := p.HiddenValues(); len(got) != 1 || got[0] != "sentinel" {
		t.Fatalf("HiddenValues worked out again: %v", got)
	}
}

// Concurrent denied explains share one policy's programs: whichever compile
// is stored first, every caller gets the same answer (run under -race).
func TestWouldPermitIsSafeConcurrently(t *testing.T) {
	p := mustParse(t, `
scopes: [{name: all_devices, match: {}}]
roles: [{name: ops, privilege: admin, permit: ["reload **"]}, {name: ro, privilege: readonly, permit: [show **]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [ro]}]`)
	var wg sync.WaitGroup
	errs := make(chan string, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got, err := p.wouldPermit("reload now", "arista_eos"); err != nil || strings.Join(got, " ") != "ops" {
				errs <- fmt.Sprintf("%v %v", got, err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}
